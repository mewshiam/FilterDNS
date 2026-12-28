use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc::UnboundedSender, watch, Semaphore};

use crate::model::dns_server::DnsServer;
use crate::model::sanction::{
    CategoryCoverage, SanctionCategory, SanctionScanEvent, SanctionServerResult,
    SanctionSiteResult, SanctionSiteStatus, SanctionTarget,
};
use crate::net::dns_wire::{build_query, next_txid, parse_reply, QTYPE_A};
use crate::net::e2e_verify::{classify_sanction_http, fetch_https_pinned_path, RawHttpsError};
use crate::net::probes::{query_doh, query_tcp, query_udp};

pub async fn run_sanction_scan(
    servers: Vec<DnsServer>,
    targets: Vec<SanctionTarget>,
    timeout_ms: u64,
    concurrency: usize,
    tx: UnboundedSender<SanctionScanEvent>,
    cancel_rx: watch::Receiver<bool>,
) {
    let sem = Arc::new(Semaphore::new(concurrency.clamp(1, 8)));
    let targets = Arc::new(targets);
    let mut handles = Vec::with_capacity(servers.len());

    for server in servers {
        if *cancel_rx.borrow() {
            break;
        }
        let permit = match sem.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => break,
        };
        if *cancel_rx.borrow() {
            drop(permit);
            break;
        }
        let tx_c = tx.clone();
        let targets_c = targets.clone();
        let cancel_c = cancel_rx.clone();
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            if *cancel_c.borrow() {
                return;
            }
            let result = scan_server_for_sanctions(&server, &targets_c, timeout_ms, &cancel_c).await;
            if !*cancel_c.borrow() {
                let _ = tx_c.send(SanctionScanEvent::ServerFinished(result));
            }
        }));
    }

    for h in handles {
        let _ = h.await;
    }
    let _ = tx.send(SanctionScanEvent::AllFinished);
}

async fn resolve_target_a(
    server: &DnsServer,
    domain: &str,
    dur: Duration,
) -> Result<(IpAddr, f64), String> {
    let wire = build_query(domain, QTYPE_A, next_txid());
    let server_ip: IpAddr = server
        .primary_ip
        .parse()
        .map_err(|e| format!("Invalid resolver IP: {e}"))?;

    let raw = match query_udp(server_ip, 53, &wire, dur).await {
        Ok(r) => r,
        Err(_) => match query_tcp(server_ip, 53, &wire, dur).await {
            Ok(r) => r,
            Err(tcp_err) => {
                if let Some(doh) = &server.doh {
                    query_doh(doh, &wire, dur).await?
                } else {
                    return Err(tcp_err);
                }
            }
        },
    };

    let parsed = parse_reply(&raw.wire_reply).map_err(|e| format!("DNS parse: {e}"))?;
    if let Some(v4) = parsed.a_records.first() {
        return Ok((IpAddr::V4(*v4), raw.rtt_ms));
    }
    if let Some(v6) = parsed.aaaa_records.first() {
        return Ok((IpAddr::V6(*v6), raw.rtt_ms));
    }
    Err("No IP returned".into())
}

async fn probe_single_target(
    server: &DnsServer,
    target: &SanctionTarget,
    dur: Duration,
) -> SanctionSiteResult {
    let dns_res = resolve_target_a(server, &target.domain, dur).await;
    let (ip, dns_rtt_ms) = match dns_res {
        Ok(v) => v,
        Err(err) => {
            return SanctionSiteResult {
                target_name: target.name.clone(),
                domain: target.domain.clone(),
                category: target.category,
                status: SanctionSiteStatus::Unreachable,
                resolved_ip: None,
                is_sni_proxied: false,
                http_status: None,
                dns_rtt_ms: None,
                http_rtt_ms: None,
                reason: format!("DNS: {err}"),
            };
        }
    };

    let ip_str = ip.to_string();
    if ip_str.starts_with("10.10.34.") {
        return SanctionSiteResult {
            target_name: target.name.clone(),
            domain: target.domain.clone(),
            category: target.category,
            status: SanctionSiteStatus::IspFiltered,
            resolved_ip: Some(ip_str.clone()),
            is_sni_proxied: false,
            http_status: None,
            dns_rtt_ms: Some(dns_rtt_ms),
            http_rtt_ms: None,
            reason: format!("DNS sinkhole ({ip_str})"),
        };
    }

    let http_dur = Duration::from_millis(dur.as_millis().clamp(2000, 5000) as u64);
    match fetch_https_pinned_path(ip, &target.domain, &target.path, http_dur).await {
        Ok(resp) => {
            let (status, reason) = classify_sanction_http(&resp, target);
            SanctionSiteResult {
                target_name: target.name.clone(),
                domain: target.domain.clone(),
                category: target.category,
                status,
                resolved_ip: Some(ip_str),
                is_sni_proxied: false,
                http_status: Some(resp.status),
                dns_rtt_ms: Some(dns_rtt_ms),
                http_rtt_ms: Some(resp.rtt_ms),
                reason,
            }
        }
        Err(err) => {
            let (status, reason) = match err {
                RawHttpsError::SniResetOrTimeout(d) => {
                    (SanctionSiteStatus::Unreachable, format!("TLS/SNI: {d}"))
                }
                RawHttpsError::TlsCert(d) => {
                    (SanctionSiteStatus::ProxyError, format!("TLS cert: {d}"))
                }
                RawHttpsError::Connect(d) => {
                    (SanctionSiteStatus::Unreachable, format!("Connect: {d}"))
                }
            };
            SanctionSiteResult {
                target_name: target.name.clone(),
                domain: target.domain.clone(),
                category: target.category,
                status,
                resolved_ip: Some(ip_str),
                is_sni_proxied: false,
                http_status: None,
                dns_rtt_ms: Some(dns_rtt_ms),
                http_rtt_ms: None,
                reason,
            }
        }
    }
}

async fn scan_server_for_sanctions(
    server: &DnsServer,
    targets: &[SanctionTarget],
    timeout_ms: u64,
    cancel_rx: &watch::Receiver<bool>,
) -> SanctionServerResult {
    let dur = Duration::from_millis(timeout_ms.clamp(1200, 5000));
    let inner_sem = Arc::new(Semaphore::new(4));
    let mut handles = Vec::with_capacity(targets.len());

    for target in targets {
        if *cancel_rx.borrow() {
            break;
        }
        let permit = match inner_sem.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => break,
        };
        let s = server.clone();
        let t = target.clone();
        let cancel_c = cancel_rx.clone();
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            if *cancel_c.borrow() {
                return None;
            }
            Some(probe_single_target(&s, &t, dur).await)
        }));
    }

    let mut site_results = Vec::with_capacity(targets.len());
    for h in handles {
        if let Ok(Some(res)) = h.await {
            site_results.push(res);
        }
    }

    summarize_server_result(server.id.clone(), site_results)
}

fn root_domain(domain: &str) -> String {
    let parts: Vec<&str> = domain.trim().trim_end_matches('.').split('.').collect();
    if parts.len() >= 2 {
        format!(
            "{}.{}",
            parts[parts.len() - 2].to_ascii_lowercase(),
            parts[parts.len() - 1].to_ascii_lowercase()
        )
    } else {
        domain.to_ascii_lowercase()
    }
}

/// Detects SNI-proxy routing when >= 2 distinct root domains resolve to the same IP.
pub fn detect_sni_proxies(results: &mut [SanctionSiteResult]) -> Vec<String> {
    let mut by_ip: HashMap<String, HashSet<String>> = HashMap::new();
    for r in results.iter() {
        if let Some(ip) = &r.resolved_ip {
            by_ip
                .entry(ip.clone())
                .or_default()
                .insert(root_domain(&r.domain));
        }
    }

    let mut proxy_ips: Vec<String> = by_ip
        .into_iter()
        .filter(|(_, roots)| roots.len() >= 2)
        .map(|(ip, _)| ip)
        .collect();
    proxy_ips.sort();

    if !proxy_ips.is_empty() {
        for r in results.iter_mut() {
            if let Some(ip) = &r.resolved_ip {
                if proxy_ips.binary_search(ip).is_ok() {
                    r.is_sni_proxied = true;
                }
            }
        }
    }
    proxy_ips
}

pub fn summarize_server_result(
    server_id: String,
    mut site_results: Vec<SanctionSiteResult>,
) -> SanctionServerResult {
    let proxy_ips = detect_sni_proxies(&mut site_results);
    let sni_proxy_detected = !proxy_ips.is_empty();

    let total_count = site_results.len();
    let unblocked_count = site_results
        .iter()
        .filter(|r| r.status == SanctionSiteStatus::Unblocked)
        .count();
    let geo_blocked_count = site_results
        .iter()
        .filter(|r| r.status == SanctionSiteStatus::GeoBlocked)
        .count();

    let rtts: Vec<f64> = site_results
        .iter()
        .filter(|r| r.status == SanctionSiteStatus::Unblocked)
        .filter_map(|r| r.http_rtt_ms.or(r.dns_rtt_ms))
        .collect();
    let avg_rtt_ms = if rtts.is_empty() {
        let any_rtts: Vec<f64> = site_results
            .iter()
            .filter_map(|r| r.dns_rtt_ms)
            .collect();
        if any_rtts.is_empty() {
            None
        } else {
            Some(any_rtts.iter().sum::<f64>() / any_rtts.len() as f64)
        }
    } else {
        Some(rtts.iter().sum::<f64>() / rtts.len() as f64)
    };

    let mut category_coverage = Vec::new();
    for cat in SanctionCategory::ALL {
        let cat_items: Vec<&SanctionSiteResult> = site_results
            .iter()
            .filter(|r| r.category == *cat)
            .collect();
        if !cat_items.is_empty() {
            let passed = cat_items
                .iter()
                .filter(|r| r.status == SanctionSiteStatus::Unblocked)
                .count();
            category_coverage.push(CategoryCoverage {
                category: *cat,
                passed,
                total: cat_items.len(),
            });
        }
    }

    SanctionServerResult {
        server_id,
        site_results,
        unblocked_count,
        geo_blocked_count,
        total_count,
        avg_rtt_ms,
        sni_proxy_detected,
        proxy_ips,
        category_coverage,
        pending: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_site(
        domain: &str,
        cat: SanctionCategory,
        status: SanctionSiteStatus,
        ip: Option<&str>,
        rtt: Option<f64>,
    ) -> SanctionSiteResult {
        SanctionSiteResult {
            target_name: domain.into(),
            domain: domain.into(),
            category: cat,
            status,
            resolved_ip: ip.map(str::to_string),
            is_sni_proxied: false,
            http_status: None,
            dns_rtt_ms: rtt,
            http_rtt_ms: rtt,
            reason: String::new(),
        }
    }

    #[test]
    fn detects_shared_sni_proxy_across_distinct_root_domains() {
        let mut results = vec![
            mk_site(
                "registry-1.docker.io",
                SanctionCategory::DevCloud,
                SanctionSiteStatus::Unblocked,
                Some("185.51.200.10"),
                Some(120.0),
            ),
            mk_site(
                "developer.nvidia.com",
                SanctionCategory::DevCloud,
                SanctionSiteStatus::Unblocked,
                Some("185.51.200.10"),
                Some(140.0),
            ),
            mk_site(
                "api.openai.com",
                SanctionCategory::Ai,
                SanctionSiteStatus::GeoBlocked,
                Some("104.18.7.192"),
                Some(90.0),
            ),
        ];

        let summary = summarize_server_result("shecan".into(), results.clone());
        assert!(summary.sni_proxy_detected);
        assert_eq!(summary.proxy_ips, vec!["185.51.200.10"]);
        assert_eq!(summary.unblocked_count, 2);
        assert_eq!(summary.geo_blocked_count, 1);
        assert_eq!(summary.total_count, 3);
        assert!(summary.site_results[0].is_sni_proxied);
        assert!(!summary.site_results[2].is_sni_proxied);

        // Ensure unique IPs do not trigger false SNI proxy flag
        results[1].resolved_ip = Some("192.0.2.5".into());
        let direct = summarize_server_result("direct".into(), results);
        assert!(!direct.sni_proxy_detected);
    }

    #[test]
    fn computes_category_coverage_breakdown() {
        let results = vec![
            mk_site(
                "registry-1.docker.io",
                SanctionCategory::DevCloud,
                SanctionSiteStatus::Unblocked,
                Some("1.2.3.4"),
                Some(100.0),
            ),
            mk_site(
                "www.oracle.com",
                SanctionCategory::DevCloud,
                SanctionSiteStatus::GeoBlocked,
                Some("5.6.7.8"),
                Some(100.0),
            ),
            mk_site(
                "api.openai.com",
                SanctionCategory::Ai,
                SanctionSiteStatus::Unblocked,
                Some("9.9.9.10"),
                Some(150.0),
            ),
        ];
        let summary = summarize_server_result("test".into(), results);
        assert_eq!(summary.category_coverage.len(), 2);
        let dev = summary
            .category_coverage
            .iter()
            .find(|c| c.category == SanctionCategory::DevCloud)
            .unwrap();
        assert_eq!((dev.passed, dev.total), (1, 2));
        assert_eq!(summary.avg_rtt_ms, Some(125.0));
    }
}
