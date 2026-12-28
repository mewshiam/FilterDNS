use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::model::sanction::{SanctionSiteStatus, SanctionTarget};
use crate::model::scan::E2eOutcome;
use crate::net::probes::{build_tls_config, compact_io_err};

#[derive(Debug, Clone)]
pub struct RawHttpsResponse {
    pub status: u16,
    pub raw_head: String,
    pub rtt_ms: f64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawHttpsError {
    SniResetOrTimeout(String),
    TlsCert(String),
    Connect(String),
}

impl RawHttpsError {
    pub fn into_detail(self) -> String {
        match self {
            RawHttpsError::SniResetOrTimeout(s)
            | RawHttpsError::TlsCert(s)
            | RawHttpsError::Connect(s) => s,
        }
    }
}

pub async fn fetch_https_pinned_path(
    ip: IpAddr,
    domain: &str,
    path: &str,
    dur: Duration,
) -> Result<RawHttpsResponse, RawHttpsError> {
    let target = SocketAddr::new(ip, 443);
    let server_name = ServerName::try_from(domain.to_string())
        .map_err(|e| RawHttpsError::Connect(format!("Invalid SNI: {e}")))?;
    let tls_cfg = build_tls_config(&[b"http/1.1"]);
    let connector = TlsConnector::from(tls_cfg);
    let req_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let t0 = Instant::now();

    let res = timeout(dur, async {
        let tcp = TcpStream::connect(target).await.map_err(|e| {
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::TimedOut
            ) {
                RawHttpsError::SniResetOrTimeout(compact_io_err(&e))
            } else {
                RawHttpsError::Connect(compact_io_err(&e))
            }
        })?;

        let mut tls = connector.connect(server_name, tcp).await.map_err(|e| {
            let msg = e.to_string();
            let low = msg.to_ascii_lowercase();
            if low.contains("invalidcertificate")
                || low.contains("certificate")
                || low.contains("unknownissuer")
                || low.contains("notvalidforname")
            {
                RawHttpsError::TlsCert(msg)
            } else {
                RawHttpsError::SniResetOrTimeout(msg)
            }
        })?;

        let req = format!(
            "GET {req_path} HTTP/1.1\r\nHost: {domain}\r\nUser-Agent: FilterDNS/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| RawHttpsError::SniResetOrTimeout(compact_io_err(&e)))?;
        let _ = tls.flush().await;

        let mut buf = vec![0u8; 4096];
        let mut total = 0usize;
        while total < buf.len() {
            match tls.read(&mut buf[total..]).await {
                Ok(0) => break,
                Ok(n) => {
                    total += n;
                    if total >= 2048 {
                        break;
                    }
                }
                Err(e) => {
                    if total == 0 {
                        return Err(RawHttpsError::SniResetOrTimeout(compact_io_err(&e)));
                    }
                    break;
                }
            }
        }

        let rtt_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let raw_head = String::from_utf8_lossy(&buf[..total]).to_string();
        let status = parse_http_status(&raw_head);
        Ok(RawHttpsResponse {
            status,
            raw_head,
            rtt_ms,
        })
    })
    .await;

    match res {
        Ok(r) => r,
        Err(_) => Err(RawHttpsError::SniResetOrTimeout("TLS/HTTP timeout".into())),
    }
}

pub fn parse_http_status(raw: &str) -> u16 {
    raw.lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0)
}

pub async fn verify_https_pinned(
    ip: IpAddr,
    domain: &str,
    block_sigs: &[String],
    dur: Duration,
) -> E2eOutcome {
    match fetch_https_pinned_path(ip, domain, "/", dur).await {
        Ok(resp) => classify_http_response(&resp.raw_head, block_sigs, resp.rtt_ms),
        Err(RawHttpsError::SniResetOrTimeout(detail)) => E2eOutcome::SniResetOrTimeout { detail },
        Err(RawHttpsError::TlsCert(detail)) => E2eOutcome::TlsCertError { detail },
        Err(RawHttpsError::Connect(detail)) => E2eOutcome::ConnectError { detail },
    }
}

pub fn classify_http_response(raw: &str, block_sigs: &[String], rtt_ms: f64) -> E2eOutcome {
    let status = parse_http_status(raw);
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

const ISP_BLOCK_SIGS: &[&str] = &[
    "peyvandha",
    "nsv1",
    "nsv2",
    "mainpolicy",
    "<title>zmn</title>",
    "10.10.34.",
];

const GEO_SANCTION_SIGS: &[&str] = &[
    "403. that's an error",
    "unsupported_country",
    "not available in your country",
    "not available in your region",
    "user location is not supported",
    "unavailable for legal reasons",
    "your client does not have permission",
    "region_not_supported",
    "export control",
    "access denied",
    "embargo",
    "sanction",
];

pub fn classify_sanction_http(
    resp: &RawHttpsResponse,
    target: &SanctionTarget,
) -> (SanctionSiteStatus, String) {
    let status = resp.status;
    let low = resp.raw_head.to_ascii_lowercase();

    for sig in ISP_BLOCK_SIGS {
        if low.contains(sig) {
            return (
                SanctionSiteStatus::IspFiltered,
                format!("ISP blockpage ({sig})"),
            );
        }
    }

    if matches!(status, 502 | 503 | 504) {
        return (
            SanctionSiteStatus::ProxyError,
            format!("HTTP {status} (proxy/upstream error)"),
        );
    }

    for sig in GEO_SANCTION_SIGS {
        if low.contains(sig) {
            return (
                SanctionSiteStatus::GeoBlocked,
                format!("Geo-blocked ({sig})"),
            );
        }
    }

    if status == 451 {
        return (
            SanctionSiteStatus::GeoBlocked,
            "HTTP 451 (legal / geo restriction)".into(),
        );
    }
    if status == 403 {
        return (
            SanctionSiteStatus::GeoBlocked,
            "HTTP 403 (forbidden / geo-block)".into(),
        );
    }
    if status == 401 && target.accept_401_as_ok {
        return (
            SanctionSiteStatus::Unblocked,
            "HTTP 401 (unblocked API)".into(),
        );
    }
    if status == 404 && target.accept_404_as_ok {
        return (
            SanctionSiteStatus::Unblocked,
            "HTTP 404 (unblocked endpoint)".into(),
        );
    }
    if (200..400).contains(&status) {
        return (SanctionSiteStatus::Unblocked, format!("HTTP {status}"));
    }
    if status == 0 {
        return (
            SanctionSiteStatus::Unreachable,
            "Empty HTTP response".into(),
        );
    }
    (SanctionSiteStatus::ProxyError, format!("HTTP {status}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::sanction::SanctionCategory;

    fn docker_target() -> SanctionTarget {
        SanctionTarget {
            name: "Docker Registry".into(),
            domain: "registry-1.docker.io".into(),
            path: "/v2/".into(),
            category: SanctionCategory::DevCloud,
            accept_401_as_ok: true,
            accept_404_as_ok: false,
        }
    }

    fn openai_target() -> SanctionTarget {
        SanctionTarget {
            name: "OpenAI API".into(),
            domain: "api.openai.com".into(),
            path: "/v1/models".into(),
            category: SanctionCategory::Ai,
            accept_401_as_ok: true,
            accept_404_as_ok: false,
        }
    }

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

    #[test]
    fn sanction_docker_401_is_unblocked_and_403_is_geoblocked() {
        let ok = RawHttpsResponse {
            status: 401,
            raw_head: "HTTP/1.1 401 Unauthorized\r\nWww-Authenticate: Bearer\r\n\r\n".into(),
            rtt_ms: 110.0,
        };
        assert_eq!(
            classify_sanction_http(&ok, &docker_target()).0,
            SanctionSiteStatus::Unblocked
        );

        let blocked = RawHttpsResponse {
            status: 403,
            raw_head: "HTTP/1.1 403 Forbidden\r\n\r\n403 Forbidden".into(),
            rtt_ms: 80.0,
        };
        assert_eq!(
            classify_sanction_http(&blocked, &docker_target()).0,
            SanctionSiteStatus::GeoBlocked
        );
    }

    #[test]
    fn sanction_openai_unsupported_country_and_451_and_isp_and_502() {
        let ok = RawHttpsResponse {
            status: 401,
            raw_head: "HTTP/1.1 401 Unauthorized\r\n\r\n{\"error\":\"missing_api_key\"}".into(),
            rtt_ms: 120.0,
        };
        assert_eq!(
            classify_sanction_http(&ok, &openai_target()).0,
            SanctionSiteStatus::Unblocked
        );

        let geo = RawHttpsResponse {
            status: 403,
            raw_head: "HTTP/1.1 403 Forbidden\r\n\r\n{\"error\":{\"code\":\"unsupported_country\"}}".into(),
            rtt_ms: 95.0,
        };
        let (st, reason) = classify_sanction_http(&geo, &openai_target());
        assert_eq!(st, SanctionSiteStatus::GeoBlocked);
        assert!(reason.contains("unsupported_country"));

        let legal = RawHttpsResponse {
            status: 451,
            raw_head: "HTTP/1.1 451 Unavailable For Legal Reasons\r\n\r\n".into(),
            rtt_ms: 70.0,
        };
        assert_eq!(
            classify_sanction_http(&legal, &openai_target()).0,
            SanctionSiteStatus::GeoBlocked
        );

        let isp = RawHttpsResponse {
            status: 302,
            raw_head: "HTTP/1.1 302 Found\r\nLocation: http://peyvandha.ir/\r\n\r\n".into(),
            rtt_ms: 15.0,
        };
        assert_eq!(
            classify_sanction_http(&isp, &openai_target()).0,
            SanctionSiteStatus::IspFiltered
        );

        let proxy_err = RawHttpsResponse {
            status: 502,
            raw_head: "HTTP/1.1 502 Bad Gateway\r\n\r\n".into(),
            rtt_ms: 210.0,
        };
        assert_eq!(
            classify_sanction_http(&proxy_err, &openai_target()).0,
            SanctionSiteStatus::ProxyError
        );
    }
}
