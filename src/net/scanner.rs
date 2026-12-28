use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc::UnboundedSender, watch, Semaphore};

use crate::model::dns_server::DnsServer;
use crate::model::region::RegionPreset;
use crate::model::scan::{
    DnsAnswerClass, DomainProbeResult, E2eOutcome, ScanConfig, ScanEvent, ServerScanResult,
    TransportKind, TransportProbeResult, TransportStatus,
};
use crate::net::classifier::{classify_dns_reply, evaluate_server};
use crate::net::dns_wire::{build_query, next_txid, parse_reply, QTYPE_A, QTYPE_HTTPS};
use crate::net::e2e_verify::verify_https_pinned;
use crate::net::probes::{query_doh, query_dot, query_tcp, query_udp, ProbeRawResult};

pub async fn run_scan(
    servers: Vec<DnsServer>,
    config: ScanConfig,
    tx: UnboundedSender<ScanEvent>,
    cancel_rx: watch::Receiver<bool>,
) {
    let sem = Arc::new(Semaphore::new(config.concurrency.max(1)));
    let cfg = Arc::new(config);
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
        let cfg_c = cfg.clone();
        let cancel_c = cancel_rx.clone();
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            if *cancel_c.borrow() {
                return;
            }
            let _ = tx_c.send(ScanEvent::ServerStarted(server.id.clone()));
            let result = scan_single_server(&server, &cfg_c, &cancel_c).await;
            if !*cancel_c.borrow() {
                let _ = tx_c.send(ScanEvent::ServerFinished(result));
            }
        }));
    }

    for h in handles {
        let _ = h.await;
    }
    let _ = tx.send(ScanEvent::AllFinished);
}

async fn query_via_transport(
    server: &DnsServer,
    transport: TransportKind,
    domain: &str,
    qtype: u16,
    dur: Duration,
) -> Result<ProbeRawResult, String> {
    let wire = build_query(domain, qtype, next_txid());
    match transport {
        TransportKind::Udp53 => {
            let ip: IpAddr = server
                .primary_ip
                .parse()
                .map_err(|e| format!("Invalid IP: {e}"))?;
            query_udp(ip, 53, &wire, dur).await
        }
        TransportKind::Tcp53 => {
            let ip: IpAddr = server
                .primary_ip
                .parse()
                .map_err(|e| format!("Invalid IP: {e}"))?;
            query_tcp(ip, 53, &wire, dur).await
        }
        TransportKind::AltUdp => {
            let port = server.alt_port.ok_or_else(|| "No alt port".to_string())?;
            let ip: IpAddr = server
                .primary_ip
                .parse()
                .map_err(|e| format!("Invalid IP: {e}"))?;
            query_udp(ip, port, &wire, dur).await
        }
        TransportKind::DoH => {
            let doh = server.doh.as_ref().ok_or_else(|| "No DoH config".to_string())?;
            query_doh(doh, &wire, dur).await
        }
        TransportKind::DoT => {
            let dot = server.dot.as_ref().ok_or_else(|| "No DoT config".to_string())?;
            query_dot(dot, &wire, dur).await
        }
    }
}

async fn probe_transport_once(
    server: &DnsServer,
    transport: TransportKind,
    canary_domain: &str,
    region: &RegionPreset,
    dur: Duration,
) -> (TransportProbeResult, Option<DomainProbeResult>) {
    match query_via_transport(server, transport, canary_domain, QTYPE_A, dur).await {
        Ok(raw) => match parse_reply(&raw.wire_reply) {
            Ok(parsed) => {
                let class = classify_dns_reply(canary_domain, QTYPE_A, &parsed, region);
                let status = if class == DnsAnswerClass::Clean {
                    TransportStatus::Clean
                } else if class.is_spoofed() {
                    TransportStatus::Spoofed
                } else {
                    TransportStatus::Blocked
                };
                let ips = parsed.ip_strings();
                let detail = if ips.is_empty() {
                    format!("{} ({})", class.label(), raw.used_proto_note)
                } else {
                    format!("{} -> {}", raw.used_proto_note, ips.join(", "))
                };
                let d_res = DomainProbeResult {
                    domain: canary_domain.to_string(),
                    qtype: QTYPE_A,
                    transport_used: transport,
                    ips,
                    https_rr_count: parsed.https_rr_count,
                    rtt_ms: Some(raw.rtt_ms),
                    dns_class: class,
                    e2e: E2eOutcome::NotRun,
                    is_sanction_target: false,
                };
                (
                    TransportProbeResult {
                        transport,
                        status,
                        rtt_ms: Some(raw.rtt_ms),
                        detail,
                    },
                    Some(d_res),
                )
            }
            Err(e) => (
                TransportProbeResult {
                    transport,
                    status: TransportStatus::Blocked,
                    rtt_ms: Some(raw.rtt_ms),
                    detail: format!("Malformed reply: {e}"),
                },
                None,
            ),
        },
        Err(err) => (
            TransportProbeResult {
                transport,
                status: TransportStatus::Blocked,
                rtt_ms: None,
                detail: err,
            },
            None,
        ),
    }
}

async fn scan_single_server(
    server: &DnsServer,
    cfg: &ScanConfig,
    cancel_rx: &watch::Receiver<bool>,
) -> ServerScanResult {
    let dur = Duration::from_millis(cfg.timeout_ms.max(800));
    let region = &cfg.region;
    let canary = region
        .censored_domains
        .first()
        .map(String::as_str)
        .unwrap_or("x.com");

    let mut kinds = vec![TransportKind::Udp53, TransportKind::Tcp53];
    if server.alt_port.is_some() {
        kinds.push(TransportKind::AltUdp);
    }
    if server.doh.is_some() {
        kinds.push(TransportKind::DoH);
    }
    if server.dot.is_some() {
        kinds.push(TransportKind::DoT);
    }

    let mut transports = Vec::with_capacity(kinds.len());
    let mut best_canary_probe: Option<DomainProbeResult> = None;

    for kind in kinds {
        if *cancel_rx.borrow() {
            return ServerScanResult::pending(server.id.clone());
        }
        let (t_res, d_res) = probe_transport_once(server, kind, canary, region, dur).await;
        if let Some(dr) = d_res {
            let replace = match &best_canary_probe {
                None => true,
                Some(prev) => {
                    (dr.dns_class == DnsAnswerClass::Clean && prev.dns_class != DnsAnswerClass::Clean)
                        || (dr.dns_class == prev.dns_class
                            && dr.transport_used.is_encrypted()
                            && !prev.transport_used.is_encrypted())
                }
            };
            if replace {
                best_canary_probe = Some(dr);
            }
        }
        transports.push(t_res);
    }

    // Choose best transport for deep domain & HTTPS RR probes.
    let preferred_order = [
        TransportKind::DoH,
        TransportKind::DoT,
        TransportKind::Udp53,
        TransportKind::Tcp53,
        TransportKind::AltUdp,
    ];
    let chosen_transport = preferred_order
        .into_iter()
        .find(|k| {
            transports
                .iter()
                .any(|t| t.transport == *k && t.status == TransportStatus::Clean)
        })
        .or_else(|| {
            preferred_order.into_iter().find(|k| {
                transports
                    .iter()
                    .any(|t| t.transport == *k && t.status == TransportStatus::Spoofed)
            })
        });

    let mut domain_probes = Vec::new();
    let mut https_rr_ok = None;

    if let Some(mut first) = best_canary_probe {
        if cfg.enable_e2e_verify && first.dns_class == DnsAnswerClass::Clean {
            if let Some(ip_str) = first.ips.first() {
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    first.e2e = verify_https_pinned(
                        ip,
                        &first.domain,
                        &region.http_block_signatures,
                        Duration::from_millis(cfg.timeout_ms.clamp(1500, 4500)),
                    )
                    .await;
                }
            }
        }
        domain_probes.push(first);
    }

    if let Some(t_kind) = chosen_transport {
        // Remaining censored domains (skip index 0 already probed as canary)
        let mut e2e_budget: usize = 1; // canary already used 1
        for domain in region.censored_domains.iter().skip(1) {
            if *cancel_rx.borrow() {
                break;
            }
            let mut dr = probe_domain(server, t_kind, domain, QTYPE_A, region, dur, false).await;
            if cfg.enable_e2e_verify && e2e_budget < 2 && dr.dns_class == DnsAnswerClass::Clean {
                if let Some(ip_str) = dr.ips.first() {
                    if let Ok(ip) = ip_str.parse::<IpAddr>() {
                        dr.e2e = verify_https_pinned(
                            ip,
                            domain,
                            &region.http_block_signatures,
                            Duration::from_millis(cfg.timeout_ms.clamp(1500, 4500)),
                        )
                        .await;
                        e2e_budget += 1;
                    }
                }
            }
            domain_probes.push(dr);
        }

        // Anti-sanction domains
        if cfg.test_sanction_domains {
            for domain in &region.sanction_domains {
                if *cancel_rx.borrow() {
                    break;
                }
                let mut dr = probe_domain(server, t_kind, domain, QTYPE_A, region, dur, true).await;
                if cfg.enable_e2e_verify && dr.dns_class == DnsAnswerClass::Clean {
                    if let Some(ip_str) = dr.ips.first() {
                        if let Ok(ip) = ip_str.parse::<IpAddr>() {
                            dr.e2e = verify_https_pinned(
                                ip,
                                domain,
                                &region.http_block_signatures,
                                Duration::from_millis(cfg.timeout_ms.clamp(1500, 4500)),
                            )
                            .await;
                        }
                    }
                }
                domain_probes.push(dr);
            }
        }

        // SafeSearch canary
        if !region.safesearch_canary.is_empty() && !*cancel_rx.borrow() {
            let dr = probe_domain(
                server,
                t_kind,
                &region.safesearch_canary,
                QTYPE_A,
                region,
                dur,
                false,
            )
            .await;
            domain_probes.push(dr);
        }

        // HTTPS RR (Type 65) stripping canary
        if !region.https_rr_canary.is_empty() && !*cancel_rx.borrow() {
            let dr = probe_domain(
                server,
                t_kind,
                &region.https_rr_canary,
                QTYPE_HTTPS,
                region,
                dur,
                false,
            )
            .await;
            https_rr_ok = Some(dr.dns_class == DnsAnswerClass::Clean);
            domain_probes.push(dr);
        }
    }

    evaluate_server(server, transports, domain_probes, https_rr_ok, cfg.enable_e2e_verify)
}

async fn probe_domain(
    server: &DnsServer,
    transport: TransportKind,
    domain: &str,
    qtype: u16,
    region: &RegionPreset,
    dur: Duration,
    is_sanction_target: bool,
) -> DomainProbeResult {
    match query_via_transport(server, transport, domain, qtype, dur).await {
        Ok(raw) => match parse_reply(&raw.wire_reply) {
            Ok(parsed) => {
                let class = classify_dns_reply(domain, qtype, &parsed, region);
                DomainProbeResult {
                    domain: domain.to_string(),
                    qtype,
                    transport_used: transport,
                    ips: parsed.ip_strings(),
                    https_rr_count: parsed.https_rr_count,
                    rtt_ms: Some(raw.rtt_ms),
                    dns_class: class,
                    e2e: E2eOutcome::NotRun,
                    is_sanction_target,
                }
            }
            Err(_) => DomainProbeResult {
                domain: domain.to_string(),
                qtype,
                transport_used: transport,
                ips: Vec::new(),
                https_rr_count: 0,
                rtt_ms: Some(raw.rtt_ms),
                dns_class: DnsAnswerClass::Error,
                e2e: E2eOutcome::NotRun,
                is_sanction_target,
            },
        },
        Err(_) => DomainProbeResult {
            domain: domain.to_string(),
            qtype,
            transport_used: transport,
            ips: Vec::new(),
            https_rr_count: 0,
            rtt_ms: None,
            dns_class: DnsAnswerClass::Error,
            e2e: E2eOutcome::NotRun,
            is_sanction_target,
        },
    }
}
