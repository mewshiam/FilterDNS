use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DnsCategory {
    GlobalEncrypted,
    PrivacyAdBlock,
    AntiSanction,
    Custom,
}

impl DnsCategory {
    pub fn label(self) -> &'static str {
        match self {
            DnsCategory::GlobalEncrypted => "Global",
            DnsCategory::PrivacyAdBlock => "Privacy",
            DnsCategory::AntiSanction => "Anti-Sanction",
            DnsCategory::Custom => "Custom",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DohConfig {
    /// IP pinned for TCP connection (avoids OS DNS bootstrap).
    pub ip: String,
    /// TLS SNI and HTTP Host header (can be a bare IP like "1.1.1.1").
    pub sni: String,
    /// HTTP request path (e.g., "/dns-query").
    pub path: String,
    /// Full template URL (used for Windows 11 DoH registration & display).
    pub template_url: String,
    /// Try HTTP/2 first before falling back to HTTP/1.1.
    pub prefer_h2: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DotConfig {
    pub ip: String,
    pub sni: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsServer {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub category: DnsCategory,
    pub primary_ip: String,
    pub secondary_ip: Option<String>,
    pub alt_port: Option<u16>,
    pub doh: Option<DohConfig>,
    pub dot: Option<DotConfig>,
    pub notes: String,
    pub is_custom: bool,
}

impl DnsServer {
    pub fn has_encrypted(&self) -> bool {
        self.doh.is_some() || self.dot.is_some()
    }

    pub fn display_ips(&self) -> String {
        match &self.secondary_ip {
            Some(sec) if !sec.trim().is_empty() => format!("{} / {}", self.primary_ip, sec),
            _ => self.primary_ip.clone(),
        }
    }
}

pub fn builtin_servers() -> Vec<DnsServer> {
    vec![
        DnsServer {
            id: "cloudflare".into(),
            name: "Cloudflare".into(),
            provider: "1.1.1.1 (Bare-IP DoH)".into(),
            category: DnsCategory::GlobalEncrypted,
            primary_ip: "1.1.1.1".into(),
            secondary_ip: Some("1.0.0.1".into()),
            alt_port: None,
            doh: Some(DohConfig {
                ip: "1.1.1.1".into(),
                sni: "1.1.1.1".into(),
                path: "/dns-query".into(),
                template_url: "https://1.1.1.1/dns-query".into(),
                prefer_h2: true,
            }),
            dot: Some(DotConfig {
                ip: "1.1.1.1".into(),
                sni: "one.one.one.one".into(),
                port: 853,
            }),
            notes: "Fastest global anycast resolver. Bare-IP DoH bypasses domain SNI blocks.".into(),
            is_custom: false,
        },
        DnsServer {
            id: "cloudflare-security".into(),
            name: "Cloudflare Security".into(),
            provider: "1.1.1.2 (Malware Block)".into(),
            category: DnsCategory::PrivacyAdBlock,
            primary_ip: "1.1.1.2".into(),
            secondary_ip: Some("1.0.0.2".into()),
            alt_port: None,
            doh: Some(DohConfig {
                ip: "1.1.1.2".into(),
                sni: "security.cloudflare-dns.com".into(),
                path: "/dns-query".into(),
                template_url: "https://security.cloudflare-dns.com/dns-query".into(),
                prefer_h2: true,
            }),
            dot: Some(DotConfig {
                ip: "1.1.1.2".into(),
                sni: "security.cloudflare-dns.com".into(),
                port: 853,
            }),
            notes: "Cloudflare resolver with malware filtering enabled.".into(),
            is_custom: false,
        },
        DnsServer {
            id: "google".into(),
            name: "Google DNS".into(),
            provider: "dns.google (Bare-IP DoH)".into(),
            category: DnsCategory::GlobalEncrypted,
            primary_ip: "8.8.8.8".into(),
            secondary_ip: Some("8.8.4.4".into()),
            alt_port: None,
            doh: Some(DohConfig {
                ip: "8.8.8.8".into(),
                sni: "8.8.8.8".into(),
                path: "/dns-query".into(),
                template_url: "https://8.8.8.8/dns-query".into(),
                prefer_h2: false,
            }),
            dot: Some(DotConfig {
                ip: "8.8.8.8".into(),
                sni: "dns.google".into(),
                port: 853,
            }),
            notes: "Google Public DNS with bare-IP DoH and DoT support.".into(),
            is_custom: false,
        },
        DnsServer {
            id: "quad9".into(),
            name: "Quad9".into(),
            provider: "quad9.net (Bare-IP DoH)".into(),
            category: DnsCategory::PrivacyAdBlock,
            primary_ip: "9.9.9.9".into(),
            secondary_ip: Some("149.112.112.112".into()),
            alt_port: None,
            doh: Some(DohConfig {
                ip: "9.9.9.9".into(),
                sni: "9.9.9.9".into(),
                path: "/dns-query".into(),
                template_url: "https://9.9.9.9/dns-query".into(),
                prefer_h2: true,
            }),
            dot: Some(DotConfig {
                ip: "9.9.9.9".into(),
                sni: "dns.quad9.net".into(),
                port: 853,
            }),
            notes: "Non-profit privacy-focused resolver with threat blocking.".into(),
            is_custom: false,
        },
        DnsServer {
            id: "adguard".into(),
            name: "AdGuard DNS".into(),
            provider: "adguard-dns.com (Bare-IP DoH)".into(),
            category: DnsCategory::PrivacyAdBlock,
            primary_ip: "94.140.14.14".into(),
            secondary_ip: Some("94.140.15.15".into()),
            alt_port: None,
            doh: Some(DohConfig {
                ip: "94.140.14.14".into(),
                sni: "94.140.14.14".into(),
                path: "/dns-query".into(),
                template_url: "https://94.140.14.14/dns-query".into(),
                prefer_h2: false,
            }),
            dot: Some(DotConfig {
                ip: "94.140.14.14".into(),
                sni: "dns.adguard-dns.com".into(),
                port: 853,
            }),
            notes: "Blocks ads and trackers at the DNS level.".into(),
            is_custom: false,
        },
        DnsServer {
            id: "opendns".into(),
            name: "OpenDNS".into(),
            provider: "Cisco Umbrella (Port 5353)".into(),
            category: DnsCategory::GlobalEncrypted,
            primary_ip: "208.67.222.222".into(),
            secondary_ip: Some("208.67.220.220".into()),
            alt_port: Some(5353),
            doh: Some(DohConfig {
                ip: "208.67.222.222".into(),
                sni: "doh.opendns.com".into(),
                path: "/dns-query".into(),
                template_url: "https://doh.opendns.com/dns-query".into(),
                prefer_h2: true,
            }),
            dot: None,
            notes: "Supports non-standard UDP/TCP port 5353 to bypass naive port-53 filters.".into(),
            is_custom: false,
        },
        DnsServer {
            id: "mullvad".into(),
            name: "Mullvad DNS".into(),
            provider: "dns.mullvad.net".into(),
            category: DnsCategory::PrivacyAdBlock,
            primary_ip: "194.242.2.2".into(),
            secondary_ip: None,
            alt_port: None,
            doh: Some(DohConfig {
                ip: "194.242.2.2".into(),
                sni: "dns.mullvad.net".into(),
                path: "/dns-query".into(),
                template_url: "https://dns.mullvad.net/dns-query".into(),
                prefer_h2: true,
            }),
            dot: Some(DotConfig {
                ip: "194.242.2.2".into(),
                sni: "dns.mullvad.net".into(),
                port: 853,
            }),
            notes: "Strict no-logging encrypted resolver operated by Mullvad.".into(),
            is_custom: false,
        },
        DnsServer {
            id: "controld".into(),
            name: "Control D".into(),
            provider: "freedns.controld.com".into(),
            category: DnsCategory::GlobalEncrypted,
            primary_ip: "76.76.2.0".into(),
            secondary_ip: Some("76.76.10.0".into()),
            alt_port: None,
            doh: Some(DohConfig {
                ip: "76.76.2.0".into(),
                sni: "freedns.controld.com".into(),
                path: "/p0".into(),
                template_url: "https://freedns.controld.com/p0".into(),
                prefer_h2: true,
            }),
            dot: Some(DotConfig {
                ip: "76.76.2.0".into(),
                sni: "p0.freedns.controld.com".into(),
                port: 853,
            }),
            notes: "Unfiltered anycast DNS with fast DoH and DoT.".into(),
            is_custom: false,
        },
        DnsServer {
            id: "dnssb".into(),
            name: "DNS.SB".into(),
            provider: "doh.dns.sb".into(),
            category: DnsCategory::PrivacyAdBlock,
            primary_ip: "185.222.222.222".into(),
            secondary_ip: Some("45.11.45.11".into()),
            alt_port: None,
            doh: Some(DohConfig {
                ip: "185.222.222.222".into(),
                sni: "doh.dns.sb".into(),
                path: "/dns-query".into(),
                template_url: "https://doh.dns.sb/dns-query".into(),
                prefer_h2: true,
            }),
            dot: Some(DotConfig {
                ip: "185.222.222.222".into(),
                sni: "dot.sb".into(),
                port: 853,
            }),
            notes: "No-logging DNSSEC-enabled resolver with global PoPs.".into(),
            is_custom: false,
        },
        DnsServer {
            id: "nextdns".into(),
            name: "NextDNS".into(),
            provider: "dns.nextdns.io".into(),
            category: DnsCategory::PrivacyAdBlock,
            primary_ip: "45.90.28.0".into(),
            secondary_ip: Some("45.90.30.0".into()),
            alt_port: None,
            doh: Some(DohConfig {
                ip: "45.90.28.0".into(),
                sni: "dns.nextdns.io".into(),
                path: "/dns-query".into(),
                template_url: "https://dns.nextdns.io".into(),
                prefer_h2: true,
            }),
            dot: Some(DotConfig {
                ip: "45.90.28.0".into(),
                sni: "dns.nextdns.io".into(),
                port: 853,
            }),
            notes: "Anycast cloud DNS resolver with DoH and DoT.".into(),
            is_custom: false,
        },
        DnsServer {
            id: "cleanbrowsing".into(),
            name: "CleanBrowsing".into(),
            provider: "Security Filter".into(),
            category: DnsCategory::PrivacyAdBlock,
            primary_ip: "185.228.168.9".into(),
            secondary_ip: Some("185.228.169.9".into()),
            alt_port: None,
            doh: Some(DohConfig {
                ip: "185.228.168.9".into(),
                sni: "doh.cleanbrowsing.org".into(),
                path: "/doh/security-filter/".into(),
                template_url: "https://doh.cleanbrowsing.org/doh/security-filter/".into(),
                prefer_h2: true,
            }),
            dot: Some(DotConfig {
                ip: "185.228.168.9".into(),
                sni: "security-filter-dns.cleanbrowsing.org".into(),
                port: 853,
            }),
            notes: "Security-filtered resolver blocking phishing and malware.".into(),
            is_custom: false,
        },
        // --- Regional Anti-Sanction / Smart DNS ---
        DnsServer {
            id: "shecan".into(),
            name: "Shecan".into(),
            provider: "shecan.ir (Smart DNS)".into(),
            category: DnsCategory::AntiSanction,
            primary_ip: "178.22.122.100".into(),
            secondary_ip: Some("185.51.200.2".into()),
            alt_port: None,
            doh: Some(DohConfig {
                ip: "178.22.122.100".into(),
                sni: "free.shecan.ir".into(),
                path: "/dns-query".into(),
                template_url: "https://free.shecan.ir/dns-query".into(),
                prefer_h2: true,
            }),
            dot: None,
            notes: "Anti-sanction Smart DNS for developer and cloud services.".into(),
            is_custom: false,
        },
        DnsServer {
            id: "electro".into(),
            name: "Electro".into(),
            provider: "electrotm.org (Smart DNS)".into(),
            category: DnsCategory::AntiSanction,
            primary_ip: "78.157.42.100".into(),
            secondary_ip: Some("78.157.42.101".into()),
            alt_port: None,
            doh: None,
            dot: None,
            notes: "Anti-sanction DNS popular for gaming and dev tooling.".into(),
            is_custom: false,
        },
        DnsServer {
            id: "begzar".into(),
            name: "Begzar".into(),
            provider: "begzar.ir (Smart DNS)".into(),
            category: DnsCategory::AntiSanction,
            primary_ip: "185.55.226.26".into(),
            secondary_ip: Some("185.55.225.25".into()),
            alt_port: None,
            doh: None,
            dot: None,
            notes: "Anti-sanction Smart DNS relay.".into(),
            is_custom: false,
        },
        DnsServer {
            id: "radar-game".into(),
            name: "Radar Game".into(),
            provider: "radar.game (Smart DNS)".into(),
            category: DnsCategory::AntiSanction,
            primary_ip: "10.202.10.10".into(),
            secondary_ip: Some("10.202.10.11".into()),
            alt_port: None,
            doh: None,
            dot: None,
            notes: "Domestic anti-sanction DNS (uses private-range resolver IP; answers are checked independently).".into(),
            is_custom: false,
        },
        DnsServer {
            id: "403-online".into(),
            name: "403.online".into(),
            provider: "403.online (Smart DNS)".into(),
            category: DnsCategory::AntiSanction,
            primary_ip: "10.202.10.202".into(),
            secondary_ip: Some("10.202.10.102".into()),
            alt_port: None,
            doh: None,
            dot: None,
            notes: "Anti-sanction DNS targeting 403-blocked developer services.".into(),
            is_custom: false,
        },
        DnsServer {
            id: "shelter".into(),
            name: "Shelter".into(),
            provider: "sheltertm.com (Smart DNS)".into(),
            category: DnsCategory::AntiSanction,
            primary_ip: "94.103.125.157".into(),
            secondary_ip: Some("94.103.125.158".into()),
            alt_port: None,
            doh: None,
            dot: None,
            notes: "Anti-sanction Smart DNS resolver.".into(),
            is_custom: false,
        },
    ]
}
