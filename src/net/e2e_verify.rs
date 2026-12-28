use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::model::scan::E2eOutcome;
use crate::net::probes::{build_tls_config, compact_io_err};

pub async fn verify_https_pinned(
    ip: IpAddr,
    domain: &str,
    block_sigs: &[String],
    dur: Duration,
) -> E2eOutcome {
    let target = SocketAddr::new(ip, 443);
    let server_name = match ServerName::try_from(domain.to_string()) {
        Ok(sn) => sn,
        Err(e) => {
            return E2eOutcome::ConnectError {
                detail: format!("Invalid SNI: {e}"),
            };
        }
    };
    let tls_cfg = build_tls_config(&[b"http/1.1"]);
    let connector = TlsConnector::from(tls_cfg);
    let t0 = Instant::now();

    let res = timeout(dur, async {
        let tcp = match TcpStream::connect(target).await {
            Ok(s) => s,
            Err(e) => {
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::TimedOut
                ) {
                    return E2eOutcome::SniResetOrTimeout {
                        detail: compact_io_err(&e),
                    };
                }
                return E2eOutcome::ConnectError {
                    detail: compact_io_err(&e),
                };
            }
        };

        let mut tls = match connector.connect(server_name, tcp).await {
            Ok(s) => s,
            Err(e) => {
                let msg = e.to_string();
                let low = msg.to_ascii_lowercase();
                if low.contains("invalidcertificate")
                    || low.contains("certificate")
                    || low.contains("unknownissuer")
                    || low.contains("notvalidforname")
                {
                    return E2eOutcome::TlsCertError { detail: msg };
                }
                return E2eOutcome::SniResetOrTimeout { detail: msg };
            }
        };

        let req = format!(
            "GET / HTTP/1.1\r\nHost: {domain}\r\nUser-Agent: FilterDNS/0.1\r\nConnection: close\r\n\r\n"
        );
        if let Err(e) = tls.write_all(req.as_bytes()).await {
            return E2eOutcome::SniResetOrTimeout {
                detail: compact_io_err(&e),
            };
        }
        let _ = tls.flush().await;

        let mut buf = vec![0u8; 4096];
        let mut total = 0usize;
        while total < buf.len() {
            match tls.read(&mut buf[total..]).await {
                Ok(0) => break,
                Ok(n) => {
                    total += n;
                    if total >= 1024 {
                        break;
                    }
                }
                Err(e) => {
                    if total == 0 {
                        return E2eOutcome::SniResetOrTimeout {
                            detail: compact_io_err(&e),
                        };
                    }
                    break;
                }
            }
        }

        let rtt_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let raw = String::from_utf8_lossy(&buf[..total]);
        classify_http_response(&raw, block_sigs, rtt_ms)
    })
    .await;

    match res {
        Ok(outcome) => outcome,
        Err(_) => E2eOutcome::SniResetOrTimeout {
            detail: "TLS/HTTP timeout".into(),
        },
    }
}

pub fn classify_http_response(raw: &str, block_sigs: &[String], rtt_ms: f64) -> E2eOutcome {
    let status = raw
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);

    let low = raw.to_ascii_lowercase();
    for sig in block_sigs {
        let needle = sig.trim().to_ascii_lowercase();
        if !needle.is_empty() && low.contains(&needle) {
            return E2eOutcome::Blockpage {
                signature: sig.clone(),
                status,
            };
        }
    }

    if status == 403 {
        return E2eOutcome::Blockpage {
            signature: "HTTP_403".into(),
            status,
        };
    }

    if (200..500).contains(&status) {
        E2eOutcome::VerifiedOk { status, rtt_ms }
    } else if status == 0 {
        E2eOutcome::SniResetOrTimeout {
            detail: "Empty HTTP reply".into(),
        }
    } else {
        E2eOutcome::ConnectError {
            detail: format!("HTTP {status}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_blockpage_signatures() {
        let sigs = vec!["nsv1".into(), "peyvandha".into(), "rkn".into()];
        let raw = "HTTP/1.1 302 Found\r\nLocation: http://peyvandha.ir/blocked\r\n\r\n";
        assert_eq!(
            classify_http_response(raw, &sigs, 42.0),
            E2eOutcome::Blockpage {
                signature: "peyvandha".into(),
                status: 302
            }
        );
    }

    #[test]
    fn accepts_clean_http_redirect_or_ok() {
        let sigs = vec!["nsv1".into()];
        let raw = "HTTP/1.1 301 Moved Permanently\r\nLocation: https://www.example.com/\r\n\r\n";
        assert_eq!(
            classify_http_response(raw, &sigs, 88.5),
            E2eOutcome::VerifiedOk {
                status: 301,
                rtt_ms: 88.5
            }
        );
    }
}
