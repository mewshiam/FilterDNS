use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::model::dns_server::{DohConfig, DotConfig};

static TLS_INIT: Once = Once::new();

#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn init_tls_provider() {
    TLS_INIT.call_once(|| {
        let _ = ring_provider().install_default();
    });
}

pub fn build_tls_config(alpn: &[&[u8]]) -> Arc<ClientConfig> {
    init_tls_provider();
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = ClientConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .expect("ring supports TLS 1.2 and 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(cfg)
}

#[derive(Debug, Clone)]
pub struct ProbeRawResult {
    pub wire_reply: Vec<u8>,
    pub rtt_ms: f64,
    pub used_proto_note: String,
}

pub async fn query_udp(
    ip: IpAddr,
    port: u16,
    wire: &[u8],
    dur: Duration,
) -> Result<ProbeRawResult, String> {
    let bind_ip = if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let target = SocketAddr::new(ip, port);
    let t0 = Instant::now();

    timeout(dur, async {
        let sock = UdpSocket::bind(bind_ip)
            .await
            .map_err(|e| format!("UDP bind: {e}"))?;
        sock.connect(target)
            .await
            .map_err(|e| format!("UDP connect: {e}"))?;
        sock.send(wire)
            .await
            .map_err(|e| format!("UDP send: {e}"))?;
        let mut buf = vec![0u8; 4096];
        let n = sock
            .recv(&mut buf)
            .await
            .map_err(|e| format!("UDP recv: {e}"))?;
        buf.truncate(n);
        Ok(ProbeRawResult {
            wire_reply: buf,
            rtt_ms: t0.elapsed().as_secs_f64() * 1000.0,
            used_proto_note: format!("UDP:{port}"),
        })
    })
    .await
    .map_err(|_| "Timeout".to_string())?
}

pub async fn query_tcp(
    ip: IpAddr,
    port: u16,
    wire: &[u8],
    dur: Duration,
) -> Result<ProbeRawResult, String> {
    let target = SocketAddr::new(ip, port);
    let t0 = Instant::now();

    timeout(dur, async {
        let mut stream = TcpStream::connect(target)
            .await
            .map_err(|e| compact_io_err(&e))?;
        let reply = exchange_dns_framed(&mut stream, wire).await?;
        Ok(ProbeRawResult {
            wire_reply: reply,
            rtt_ms: t0.elapsed().as_secs_f64() * 1000.0,
            used_proto_note: format!("TCP:{port}"),
        })
    })
    .await
    .map_err(|_| "Timeout".to_string())?
}

pub async fn query_dot(
    dot: &DotConfig,
    wire: &[u8],
    dur: Duration,
) -> Result<ProbeRawResult, String> {
    let ip: IpAddr = dot
        .ip
        .parse()
        .map_err(|e| format!("Invalid DoT IP '{}': {e}", dot.ip))?;
    let target = SocketAddr::new(ip, dot.port);
    let server_name = ServerName::try_from(dot.sni.clone())
        .map_err(|e| format!("Invalid DoT SNI '{}': {e}", dot.sni))?;
    let tls_cfg = build_tls_config(&[b"dot"]);
    let connector = TlsConnector::from(tls_cfg);
    let t0 = Instant::now();

    timeout(dur, async {
        let tcp = TcpStream::connect(target)
            .await
            .map_err(|e| compact_io_err(&e))?;
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("TLS: {e}"))?;
        let reply = exchange_dns_framed(&mut tls, wire).await?;
        Ok(ProbeRawResult {
            wire_reply: reply,
            rtt_ms: t0.elapsed().as_secs_f64() * 1000.0,
            used_proto_note: format!("DoT:{}", dot.port),
        })
    })
    .await
    .map_err(|_| "Timeout".to_string())?
}

async fn exchange_dns_framed<S>(stream: &mut S, wire: &[u8]) -> Result<Vec<u8>, String>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let len_u16 = u16::try_from(wire.len()).map_err(|_| "DNS query too large".to_string())?;
    let mut framed = Vec::with_capacity(2 + wire.len());
    framed.extend_from_slice(&len_u16.to_be_bytes());
    framed.extend_from_slice(wire);
    stream
        .write_all(&framed)
        .await
        .map_err(|e| format!("Write: {e}"))?;
    stream.flush().await.map_err(|e| format!("Flush: {e}"))?;

    let mut len_buf = [0u8; 2];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("Read len: {e}"))?;
    let rlen = u16::from_be_bytes(len_buf) as usize;
    if rlen == 0 || rlen > 8192 {
        return Err(format!("Invalid framed DNS reply length: {rlen}"));
    }
    let mut rbuf = vec![0u8; rlen];
    stream
        .read_exact(&mut rbuf)
        .await
        .map_err(|e| format!("Read body: {e}"))?;
    Ok(rbuf)
}

pub async fn query_doh(
    doh: &DohConfig,
    wire: &[u8],
    dur: Duration,
) -> Result<ProbeRawResult, String> {
    if doh.prefer_h2 {
        match query_doh_version(doh, wire, dur, true).await {
            Ok(res) => Ok(res),
            Err(h2_err) => {
                // Fallback to HTTP/1.1 if HTTP/2 stalls or is reset
                query_doh_version(doh, wire, dur, false)
                    .await
                    .map_err(|h1_err| format!("H2: {h2_err}; H1: {h1_err}"))
            }
        }
    } else {
        match query_doh_version(doh, wire, dur, false).await {
            Ok(res) => Ok(res),
            Err(h1_err) => {
                // Fallback to HTTP/2 (handles ISP quirk where H1 to 1.1.1.1 breaks)
                query_doh_version(doh, wire, dur, true)
                    .await
                    .map_err(|h2_err| format!("H1: {h1_err}; H2: {h2_err}"))
            }
        }
    }
}

async fn query_doh_version(
    doh: &DohConfig,
    wire: &[u8],
    dur: Duration,
    use_h2: bool,
) -> Result<ProbeRawResult, String> {
    let ip: IpAddr = doh
        .ip
        .parse()
        .map_err(|e| format!("Invalid DoH IP '{}': {e}", doh.ip))?;
    let target = SocketAddr::new(ip, 443);
    let server_name = ServerName::try_from(doh.sni.clone())
        .map_err(|e| format!("Invalid DoH SNI '{}': {e}", doh.sni))?;
    let alpn: &[&[u8]] = if use_h2 { &[b"h2"] } else { &[b"http/1.1"] };
    let tls_cfg = build_tls_config(alpn);
    let connector = TlsConnector::from(tls_cfg);
    let path = if doh.path.starts_with('/') {
        doh.path.clone()
    } else {
        format!("/{}", doh.path)
    };
    let host = doh.sni.clone();
    let payload = Bytes::copy_from_slice(wire);
    let t0 = Instant::now();

    timeout(dur, async {
        let tcp = TcpStream::connect(target)
            .await
            .map_err(|e| compact_io_err(&e))?;
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("TLS: {e}"))?;
        let io = TokioIo::new(tls);

        let req = Request::builder()
            .method("POST")
            .uri(&path)
            .header("host", &host)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(Full::new(payload))
            .map_err(|e| format!("Req build: {e}"))?;

        let resp = if use_h2 {
            let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                .await
                .map_err(|e| format!("H2 handshake: {e}"))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| format!("H2 send: {e}"))?
        } else {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
                .await
                .map_err(|e| format!("H1 handshake: {e}"))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| format!("H1 send: {e}"))?
        };

        let status = resp.status();
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("Body read: {e}"))?
            .to_bytes();

        if !status.is_success() {
            return Err(format!("HTTP {}", status.as_u16()));
        }
        if body.len() < 12 {
            return Err("Short DoH reply".into());
        }

        Ok(ProbeRawResult {
            wire_reply: body.to_vec(),
            rtt_ms: t0.elapsed().as_secs_f64() * 1000.0,
            used_proto_note: if use_h2 { "DoH/H2" } else { "DoH/H1" }.into(),
        })
    })
    .await
    .map_err(|_| "Timeout".to_string())?
}

pub fn compact_io_err(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::ConnectionReset => "TCP RST".into(),
        std::io::ErrorKind::ConnectionRefused => "Refused".into(),
        std::io::ErrorKind::TimedOut => "Timeout".into(),
        std::io::ErrorKind::UnexpectedEof => "EOF".into(),
        _ => e.to_string(),
    }
}
