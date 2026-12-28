use std::net::Ipv4Addr;

use crate::model::dns_server::{DnsCategory, DnsServer};
use crate::model::region::RegionPreset;
use crate::model::scan::{
    BypassVerdict, DnsAnswerClass, DomainProbeResult, E2eOutcome, RecommendedApply,
    ServerScanResult, TransportKind, TransportProbeResult, TransportStatus,
};
use crate::net::dns_wire::{ParsedDnsReply, QTYPE_HTTPS};

pub const SAFESEARCH_IP: Ipv4Addr = Ipv4Addr::new(216, 239, 38, 120);

/// Classifies DNS **answer** IPs only — never the resolver's own IP,
/// so domestic anti-sanction resolvers (e.g. Radar 10.202.10.10) aren't falsely flagged.
pub fn classify_dns_reply(
    domain: &str,
    qtype: u16,
    reply: &ParsedDnsReply,
    region: &RegionPreset,
) -> DnsAnswerClass {
    if qtype == QTYPE_HTTPS {
        return if reply.https_rr_count > 0 {
            DnsAnswerClass::Clean
        } else {
            DnsAnswerClass::HttpsRrStripped
        };
    }

    if reply.rcode != 0 {
        return DnsAnswerClass::EmptyOrNxdomain;
    }

    if reply.a_records.is_empty() && reply.aaaa_records.is_empty() {
        return DnsAnswerClass::EmptyOrNxdomain;
    }

    for ip in &reply.a_records {
        let s = ip.to_string();
        if region
            .sinkhole_prefixes
            .iter()
            .any(|pfx| !pfx.is_empty() && s.starts_with(pfx))
        {
            return DnsAnswerClass::Sinkhole;
        }
    }

    if domain.eq_ignore_ascii_case(&region.safesearch_canary)
        && reply.a_records.contains(&SAFESEARCH_IP)
    {
        return DnsAnswerClass::ForcedSafeSearch;
    }

    for ip in &reply.a_records {
        if is_private_or_bogon(*ip) {
            return DnsAnswerClass::PrivateHijack;
        }
    }

    DnsAnswerClass::Clean
}

fn is_private_or_bogon(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || o[0] == 127
        || o[0] == 0
        || (o[0] == 169 && o[1] == 254)
}

pub fn evaluate_server(
    server: &DnsServer,
    transports: Vec<TransportProbeResult>,
    domain_probes: Vec<DomainProbeResult>,
    https_rr_ok: Option<bool>,
    e2e_enabled: bool,
) -> ServerScanResult {
    let any_reachable = transports
        .iter()
        .any(|t| matches!(t.status, TransportStatus::Clean | TransportStatus::Spoofed));

    if !any_reachable {
        return ServerScanResult {
            server_id: server.id.clone(),
            verdict: BypassVerdict::Unreachable,
            score: 0,
            best_rtt_ms: None,
            transports,
            domain_probes,
            https_rr_ok,
            recommended: RecommendedApply::None,
            summary: "No transport responded within timeout".into(),
            findings: vec!["UDP:53, TCP:53, and configured encrypted transports timed out or were refused.".into()],
        };
    }

    let udp_status = transports
        .iter()
        .find(|t| t.transport == TransportKind::Udp53)
        .map(|t| t.status);
    let tcp_clean = transports
        .iter()
        .any(|t| t.transport == TransportKind::Tcp53 && t.status == TransportStatus::Clean);
    let doh_clean = transports
        .iter()
        .any(|t| t.transport == TransportKind::DoH && t.status == TransportStatus::Clean);
    let dot_clean = transports
        .iter()
        .any(|t| t.transport == TransportKind::DoT && t.status == TransportStatus::Clean);
    let alt_clean = transports
        .iter()
        .any(|t| t.transport == TransportKind::AltUdp && t.status == TransportStatus::Clean);
    let any_clean_transport = transports.iter().any(|t| t.status == TransportStatus::Clean);

    let best_rtt_ms = transports
        .iter()
        .filter(|t| t.status == TransportStatus::Clean)
        .filter_map(|t| t.rtt_ms)
        .fold(None::<f64>, |acc, v| Some(acc.map_or(v, |a| a.min(v))))
        .or_else(|| {
            transports
                .iter()
                .filter_map(|t| t.rtt_ms)
                .fold(None::<f64>, |acc, v| Some(acc.map_or(v, |a| a.min(v))))
        });

    let a_probes: Vec<&DomainProbeResult> = domain_probes
        .iter()
        .filter(|d| d.qtype != QTYPE_HTTPS)
        .collect();
    let censored_probes: Vec<&DomainProbeResult> =
        a_probes.iter().copied().filter(|d| !d.is_sanction_target).collect();

    let clean_a_count = a_probes
        .iter()
        .filter(|d| d.dns_class == DnsAnswerClass::Clean)
        .count();
    let spoofed_a_count = a_probes
        .iter()
        .filter(|d| d.dns_class.is_spoofed())
        .count();

    let e2e_ok_count = a_probes
        .iter()
        .filter(|d| matches!(d.e2e, E2eOutcome::VerifiedOk { .. }))
        .count();
    let e2e_blocked_count = a_probes
        .iter()
        .filter(|d| {
            matches!(
                d.e2e,
                E2eOutcome::SniResetOrTimeout { .. }
                    | E2eOutcome::Blockpage { .. }
                    | E2eOutcome::TlsCertError { .. }
            )
        })
        .count();
    let e2e_ran = e2e_enabled && (e2e_ok_count > 0 || e2e_blocked_count > 0);

    let mut findings = Vec::new();
    let plain_udp_bad = matches!(
        udp_status,
        Some(TransportStatus::Spoofed) | Some(TransportStatus::Blocked)
    );
    let encrypted_clean = doh_clean || dot_clean;

    if plain_udp_bad && doh_clean {
        findings.push("Plain UDP:53 is censored, but bare-IP/domain DoH returned clean answers.".into());
    }
    if plain_udp_bad && dot_clean {
        findings.push("Plain UDP:53 is censored, but DoT:853 returned clean answers.".into());
    }
    if plain_udp_bad && tcp_clean {
        findings.push("TCP:53 clean fallback detected despite UDP:53 interference.".into());
    }
    if plain_udp_bad && alt_clean {
        findings.push("Alternate UDP port 5353 bypassed port-53 filtering.".into());
    }
    if https_rr_ok == Some(false) {
        findings.push("Type 65 HTTPS RR record was stripped (possible DPI downgrade).".into());
    } else if https_rr_ok == Some(true) {
        findings.push("Type 65 HTTPS RR record preserved intact.".into());
    }
    if e2e_ok_count > 0 {
        findings.push(format!("{e2e_ok_count} domain(s) verified end-to-end over TLS/HTTP."));
    }
    if e2e_blocked_count > 0 {
        findings.push(format!(
            "{e2e_blocked_count} domain(s) hit DPI/SNI reset or ISP blockpage after DNS resolution."
        ));
    }
    if spoofed_a_count > 0 {
        findings.push(format!("{spoofed_a_count} DNS reply/replies showed sinkhole, hijack, or forced SafeSearch."));
    }

    let (verdict, recommended, summary) = if !any_clean_transport && spoofed_a_count > 0 {
        (
            BypassVerdict::Spoofed,
            RecommendedApply::None,
            "All working transports returned spoofed or hijacked DNS answers".into(),
        )
    } else if server.category == DnsCategory::AntiSanction && clean_a_count > 0 && e2e_ok_count > 0 {
        (
            BypassVerdict::SmartDnsBypass,
            if doh_clean {
                RecommendedApply::Win11DoH
            } else {
                RecommendedApply::PlainDns
            },
            "Anti-sanction Smart DNS resolved and verified end-to-end".into(),
        )
    } else if plain_udp_bad && (encrypted_clean || tcp_clean || alt_clean) {
        let rec = if encrypted_clean {
            RecommendedApply::LocalProxy
        } else {
            RecommendedApply::PlainDns
        };
        let label = if doh_clean {
            "DoH"
        } else if dot_clean {
            "DoT"
        } else if tcp_clean {
            "TCP:53"
        } else {
            "UDP:5353"
        };
        (
            BypassVerdict::EncryptedOnlyBypass,
            rec,
            format!("UDP:53 blocked/spoofed — clean via {label} (use Local Proxy or Win11 DoH)"),
        )
    } else if !censored_probes.is_empty()
        && clean_a_count > 0
        && e2e_ran
        && e2e_ok_count == 0
        && e2e_blocked_count > 0
    {
        (
            BypassVerdict::DnsCleanDpiBlocked,
            if doh_clean {
                RecommendedApply::Win11DoH
            } else {
                RecommendedApply::PlainDns
            },
            "DNS returned real IPs, but ISP DPI/SNI blocks direct HTTPS".into(),
        )
    } else if clean_a_count > 0 {
        let rec = if doh_clean {
            RecommendedApply::Win11DoH
        } else if encrypted_clean {
            RecommendedApply::LocalProxy
        } else {
            RecommendedApply::PlainDns
        };
        (
            BypassVerdict::FullBypass,
            rec,
            if e2e_ok_count > 0 {
                "Unspoofed DNS + end-to-end TLS/HTTP verified".into()
            } else {
                "Clean DNS answers across tested domains".into()
            },
        )
    } else {
        (
            BypassVerdict::Spoofed,
            RecommendedApply::None,
            "Returned spoofed, empty, or error answers on test domains".into(),
        )
    };

    let score = compute_score(
        verdict,
        clean_a_count,
        a_probes.len(),
        doh_clean,
        dot_clean,
        https_rr_ok,
        best_rtt_ms,
    );

    ServerScanResult {
        server_id: server.id.clone(),
        verdict,
        score,
        best_rtt_ms,
        transports,
        domain_probes,
        https_rr_ok,
        recommended,
        summary,
        findings,
    }
}

fn compute_score(
    verdict: BypassVerdict,
    clean_count: usize,
    total_count: usize,
    doh_clean: bool,
    dot_clean: bool,
    https_rr_ok: Option<bool>,
    best_rtt_ms: Option<f64>,
) -> u8 {
    let base: f64 = match verdict {
        BypassVerdict::FullBypass => 72.0,
        BypassVerdict::SmartDnsBypass => 66.0,
        BypassVerdict::EncryptedOnlyBypass => 58.0,
        BypassVerdict::DnsCleanDpiBlocked => 38.0,
        BypassVerdict::Spoofed => 12.0,
        BypassVerdict::Unreachable | BypassVerdict::Pending => return 0,
    };

    let ratio = if total_count > 0 {
        clean_count as f64 / total_count as f64
    } else {
        0.0
    };
    let mut score = base + ratio * 10.0;
    if doh_clean {
        score += 7.0;
    }
    if dot_clean {
        score += 4.0;
    }
    if https_rr_ok == Some(true) {
        score += 3.0;
    } else if https_rr_ok == Some(false) {
        score -= 8.0;
    }
    if let Some(rtt) = best_rtt_ms {
        let speed_bonus = ((250.0 - rtt).clamp(0.0, 250.0) / 250.0) * 6.0;
        score += speed_bonus;
    }

    score.round().clamp(1.0, 100.0) as u8
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::region::RegionId;

    fn test_server(category: DnsCategory, primary_ip: &str) -> DnsServer {
        DnsServer {
            id: "test".into(),
            name: "Test".into(),
            provider: "Test".into(),
            category,
            primary_ip: primary_ip.into(),
            secondary_ip: None,
            alt_port: None,
            doh: None,
            dot: None,
            notes: String::new(),
            is_custom: false,
        }
    }

    #[test]
    fn classifies_ir_sinkhole_and_safesearch_and_hijack() {
        let ir = RegionPreset::for_region(RegionId::Iran);

        let sinkhole = ParsedDnsReply {
            a_records: vec![Ipv4Addr::new(10, 10, 34, 35)],
            ..Default::default()
        };
        assert_eq!(
            classify_dns_reply("x.com", 1, &sinkhole, &ir),
            DnsAnswerClass::Sinkhole
        );

        let safe = ParsedDnsReply {
            a_records: vec![SAFESEARCH_IP],
            ..Default::default()
        };
        assert_eq!(
            classify_dns_reply("google.com", 1, &safe, &ir),
            DnsAnswerClass::ForcedSafeSearch
        );

        let hijack = ParsedDnsReply {
            a_records: vec![Ipv4Addr::new(192, 168, 1, 1)],
            ..Default::default()
        };
        assert_eq!(
            classify_dns_reply("youtube.com", 1, &hijack, &ir),
            DnsAnswerClass::PrivateHijack
        );

        let stripped = ParsedDnsReply {
            https_rr_count: 0,
            ..Default::default()
        };
        assert_eq!(
            classify_dns_reply("cloudflare.com", QTYPE_HTTPS, &stripped, &ir),
            DnsAnswerClass::HttpsRrStripped
        );
    }

    #[test]
    fn radar_private_resolver_ip_with_public_answers_is_clean() {
        let ir = RegionPreset::for_region(RegionId::Iran);
        let reply = ParsedDnsReply {
            a_records: vec![Ipv4Addr::new(185, 199, 108, 153)],
            ..Default::default()
        };
        assert_eq!(
            classify_dns_reply("registry-1.docker.io", 1, &reply, &ir),
            DnsAnswerClass::Clean
        );

        let server = test_server(DnsCategory::AntiSanction, "10.202.10.10");
        let transports = vec![TransportProbeResult {
            transport: TransportKind::Udp53,
            status: TransportStatus::Clean,
            rtt_ms: Some(25.0),
            detail: "OK".into(),
        }];
        let probes = vec![DomainProbeResult {
            domain: "registry-1.docker.io".into(),
            qtype: 1,
            transport_used: TransportKind::Udp53,
            ips: vec!["185.199.108.153".into()],
            https_rr_count: 0,
            rtt_ms: Some(25.0),
            dns_class: DnsAnswerClass::Clean,
            e2e: E2eOutcome::VerifiedOk {
                status: 200,
                rtt_ms: 95.0,
            },
            is_sanction_target: true,
        }];
        let res = evaluate_server(&server, transports, probes, Some(true), true);
        assert_eq!(res.verdict, BypassVerdict::SmartDnsBypass);
        assert!(res.score >= 70);
    }

    #[test]
    fn encrypted_only_fallback_when_udp_spoofed_and_doh_clean() {
        let server = test_server(DnsCategory::GlobalEncrypted, "1.1.1.1");
        let transports = vec![
            TransportProbeResult {
                transport: TransportKind::Udp53,
                status: TransportStatus::Spoofed,
                rtt_ms: Some(12.0),
                detail: "Sinkhole".into(),
            },
            TransportProbeResult {
                transport: TransportKind::DoH,
                status: TransportStatus::Clean,
                rtt_ms: Some(68.0),
                detail: "DoH/H2".into(),
            },
        ];
        let probes = vec![DomainProbeResult {
            domain: "x.com".into(),
            qtype: 1,
            transport_used: TransportKind::DoH,
            ips: vec!["104.244.42.1".into()],
            https_rr_count: 0,
            rtt_ms: Some(68.0),
            dns_class: DnsAnswerClass::Clean,
            e2e: E2eOutcome::VerifiedOk {
                status: 301,
                rtt_ms: 110.0,
            },
            is_sanction_target: false,
        }];
        let res = evaluate_server(&server, transports, probes, Some(true), true);
        assert_eq!(res.verdict, BypassVerdict::EncryptedOnlyBypass);
        assert_eq!(res.recommended, RecommendedApply::LocalProxy);
    }

    #[test]
    fn dns_clean_dpi_blocked_separation() {
        let server = test_server(DnsCategory::GlobalEncrypted, "9.9.9.9");
        let transports = vec![TransportProbeResult {
            transport: TransportKind::DoH,
            status: TransportStatus::Clean,
            rtt_ms: Some(90.0),
            detail: "DoH/H2".into(),
        }];
        let probes = vec![DomainProbeResult {
            domain: "x.com".into(),
            qtype: 1,
            transport_used: TransportKind::DoH,
            ips: vec!["104.244.42.1".into()],
            https_rr_count: 0,
            rtt_ms: Some(90.0),
            dns_class: DnsAnswerClass::Clean,
            e2e: E2eOutcome::SniResetOrTimeout {
                detail: "TCP RST".into(),
            },
            is_sanction_target: false,
        }];
        let res = evaluate_server(&server, transports, probes, Some(false), true);
        assert_eq!(res.verdict, BypassVerdict::DnsCleanDpiBlocked);
    }
}
