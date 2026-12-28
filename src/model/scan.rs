use serde::{Deserialize, Serialize};

use crate::model::region::RegionPreset;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransportKind {
    Udp53,
    Tcp53,
    AltUdp,
    DoH,
    DoT,
}

impl TransportKind {
    pub fn short_label(self) -> &'static str {
        match self {
            TransportKind::Udp53 => "UDP",
            TransportKind::Tcp53 => "TCP",
            TransportKind::AltUdp => "5353",
            TransportKind::DoH => "DoH",
            TransportKind::DoT => "DoT",
        }
    }

    pub fn is_encrypted(self) -> bool {
        matches!(self, TransportKind::DoH | TransportKind::DoT)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransportStatus {
    Clean,
    Spoofed,
    Blocked,
    Untested,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransportProbeResult {
    pub transport: TransportKind,
    pub status: TransportStatus,
    pub rtt_ms: Option<f64>,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DnsAnswerClass {
    Clean,
    Sinkhole,
    ForcedSafeSearch,
    PrivateHijack,
    HttpsRrStripped,
    EmptyOrNxdomain,
    Error,
}

impl DnsAnswerClass {
    pub fn label(self) -> &'static str {
        match self {
            DnsAnswerClass::Clean => "Clean",
            DnsAnswerClass::Sinkhole => "Sinkhole",
            DnsAnswerClass::ForcedSafeSearch => "SafeSearch",
            DnsAnswerClass::PrivateHijack => "Hijack",
            DnsAnswerClass::HttpsRrStripped => "RR Stripped",
            DnsAnswerClass::EmptyOrNxdomain => "Empty/NX",
            DnsAnswerClass::Error => "Error",
        }
    }

    pub fn is_spoofed(self) -> bool {
        matches!(
            self,
            DnsAnswerClass::Sinkhole
                | DnsAnswerClass::ForcedSafeSearch
                | DnsAnswerClass::PrivateHijack
                | DnsAnswerClass::HttpsRrStripped
        )
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum E2eOutcome {
    NotRun,
    VerifiedOk { status: u16, rtt_ms: f64 },
    Blockpage { signature: String, status: u16 },
    SniResetOrTimeout { detail: String },
    TlsCertError { detail: String },
    ConnectError { detail: String },
}

impl E2eOutcome {
    pub fn short_label(&self) -> String {
        match self {
            E2eOutcome::NotRun => "—".into(),
            E2eOutcome::VerifiedOk { status, rtt_ms } => format!("HTTP {status} ({rtt_ms:.0}ms)"),
            E2eOutcome::Blockpage { signature, status } => format!("Block ({status}/{signature})"),
            E2eOutcome::SniResetOrTimeout { .. } => "DPI/SNI Reset".into(),
            E2eOutcome::TlsCertError { .. } => "TLS Error".into(),
            E2eOutcome::ConnectError { .. } => "Conn Err".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainProbeResult {
    pub domain: String,
    pub qtype: u16,
    pub transport_used: TransportKind,
    pub ips: Vec<String>,
    pub https_rr_count: usize,
    pub rtt_ms: Option<f64>,
    pub dns_class: DnsAnswerClass,
    pub e2e: E2eOutcome,
    pub is_sanction_target: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BypassVerdict {
    FullBypass,
    SmartDnsBypass,
    EncryptedOnlyBypass,
    DnsCleanDpiBlocked,
    Spoofed,
    Unreachable,
    Pending,
}

impl BypassVerdict {
    pub fn label(self) -> &'static str {
        match self {
            BypassVerdict::FullBypass => "Full Bypass",
            BypassVerdict::SmartDnsBypass => "Smart DNS",
            BypassVerdict::EncryptedOnlyBypass => "Encrypted Only",
            BypassVerdict::DnsCleanDpiBlocked => "DPI Blocked",
            BypassVerdict::Spoofed => "Spoofed",
            BypassVerdict::Unreachable => "Unreachable",
            BypassVerdict::Pending => "Pending",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            BypassVerdict::FullBypass => 6,
            BypassVerdict::SmartDnsBypass => 5,
            BypassVerdict::EncryptedOnlyBypass => 4,
            BypassVerdict::DnsCleanDpiBlocked => 3,
            BypassVerdict::Spoofed => 2,
            BypassVerdict::Unreachable => 1,
            BypassVerdict::Pending => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecommendedApply {
    PlainDns,
    Win11DoH,
    LocalProxy,
    None,
}

impl RecommendedApply {
    pub fn label(self) -> &'static str {
        match self {
            RecommendedApply::PlainDns => "Plain DNS",
            RecommendedApply::Win11DoH => "Win11 DoH",
            RecommendedApply::LocalProxy => "Local Proxy",
            RecommendedApply::None => "None",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerScanResult {
    pub server_id: String,
    pub verdict: BypassVerdict,
    pub score: u8,
    pub best_rtt_ms: Option<f64>,
    pub transports: Vec<TransportProbeResult>,
    pub domain_probes: Vec<DomainProbeResult>,
    pub https_rr_ok: Option<bool>,
    pub recommended: RecommendedApply,
    pub summary: String,
    pub findings: Vec<String>,
}

impl ServerScanResult {
    pub fn pending(server_id: String) -> Self {
        Self {
            server_id,
            verdict: BypassVerdict::Pending,
            score: 0,
            best_rtt_ms: None,
            transports: Vec::new(),
            domain_probes: Vec::new(),
            https_rr_ok: None,
            recommended: RecommendedApply::None,
            summary: "Not scanned yet".into(),
            findings: Vec::new(),
        }
    }

    pub fn transport_status(&self, kind: TransportKind) -> Option<&TransportProbeResult> {
        self.transports.iter().find(|t| t.transport == kind)
    }
}

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub region: RegionPreset,
    pub timeout_ms: u64,
    pub concurrency: usize,
    pub enable_e2e_verify: bool,
    pub test_sanction_domains: bool,
}

#[derive(Debug, Clone)]
pub enum ScanEvent {
    ServerStarted(String),
    ServerFinished(ServerScanResult),
    AllFinished,
}
