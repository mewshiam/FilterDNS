use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SanctionCategory {
    DevCloud,
    Ai,
    Gaming,
    DesignTools,
    Custom,
}

impl SanctionCategory {
    pub const ALL: &'static [SanctionCategory] = &[
        SanctionCategory::DevCloud,
        SanctionCategory::Ai,
        SanctionCategory::Gaming,
        SanctionCategory::DesignTools,
        SanctionCategory::Custom,
    ];

    pub fn label(self) -> &'static str {
        match self {
            SanctionCategory::DevCloud => "Dev & cloud",
            SanctionCategory::Ai => "AI",
            SanctionCategory::Gaming => "Gaming",
            SanctionCategory::DesignTools => "Design & tools",
            SanctionCategory::Custom => "Custom",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            SanctionCategory::DevCloud => "Dev",
            SanctionCategory::Ai => "AI",
            SanctionCategory::Gaming => "Game",
            SanctionCategory::DesignTools => "Tools",
            SanctionCategory::Custom => "Custom",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanctionTarget {
    pub name: String,
    pub domain: String,
    pub path: String,
    pub category: SanctionCategory,
    pub accept_401_as_ok: bool,
    pub accept_404_as_ok: bool,
}

impl SanctionTarget {
    pub fn custom_from_domain(raw: &str) -> Option<Self> {
        let trimmed = raw
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://");
        if trimmed.is_empty() {
            return None;
        }
        let (domain, path) = match trimmed.find('/') {
            Some(idx) => {
                let d = trimmed[..idx].trim().trim_end_matches('/');
                let p = trimmed[idx..].trim();
                (d, if p.is_empty() { "/" } else { p })
            }
            None => (trimmed.trim_end_matches('/'), "/"),
        };
        if domain.is_empty() || !domain.contains('.') {
            return None;
        }
        Some(Self {
            name: domain.to_string(),
            domain: domain.to_ascii_lowercase(),
            path: path.to_string(),
            category: SanctionCategory::Custom,
            accept_401_as_ok: false,
            accept_404_as_ok: true,
        })
    }
}

pub fn builtin_sanction_targets() -> Vec<SanctionTarget> {
    vec![
        // Dev & cloud
        SanctionTarget {
            name: "Docker Registry".into(),
            domain: "registry-1.docker.io".into(),
            path: "/v2/".into(),
            category: SanctionCategory::DevCloud,
            accept_401_as_ok: true,
            accept_404_as_ok: false,
        },
        SanctionTarget {
            name: "Android Developers".into(),
            domain: "developer.android.com".into(),
            path: "/".into(),
            category: SanctionCategory::DevCloud,
            accept_401_as_ok: false,
            accept_404_as_ok: false,
        },
        SanctionTarget {
            name: "Google Cloud".into(),
            domain: "cloud.google.com".into(),
            path: "/".into(),
            category: SanctionCategory::DevCloud,
            accept_401_as_ok: false,
            accept_404_as_ok: false,
        },
        SanctionTarget {
            name: "NVIDIA Developer".into(),
            domain: "developer.nvidia.com".into(),
            path: "/".into(),
            category: SanctionCategory::DevCloud,
            accept_401_as_ok: false,
            accept_404_as_ok: false,
        },
        SanctionTarget {
            name: "Google Downloads".into(),
            domain: "dl.google.com".into(),
            path: "/".into(),
            category: SanctionCategory::DevCloud,
            accept_401_as_ok: false,
            accept_404_as_ok: true,
        },
        SanctionTarget {
            name: "Oracle".into(),
            domain: "www.oracle.com".into(),
            path: "/".into(),
            category: SanctionCategory::DevCloud,
            accept_401_as_ok: false,
            accept_404_as_ok: false,
        },
        // AI
        SanctionTarget {
            name: "Google AI Studio".into(),
            domain: "aistudio.google.com".into(),
            path: "/".into(),
            category: SanctionCategory::Ai,
            accept_401_as_ok: false,
            accept_404_as_ok: false,
        },
        SanctionTarget {
            name: "Gemini API".into(),
            domain: "generativelanguage.googleapis.com".into(),
            path: "/".into(),
            category: SanctionCategory::Ai,
            accept_401_as_ok: true,
            accept_404_as_ok: true,
        },
        SanctionTarget {
            name: "OpenAI API".into(),
            domain: "api.openai.com".into(),
            path: "/v1/models".into(),
            category: SanctionCategory::Ai,
            accept_401_as_ok: true,
            accept_404_as_ok: false,
        },
        SanctionTarget {
            name: "Hugging Face".into(),
            domain: "huggingface.co".into(),
            path: "/".into(),
            category: SanctionCategory::Ai,
            accept_401_as_ok: false,
            accept_404_as_ok: false,
        },
        SanctionTarget {
            name: "Claude".into(),
            domain: "claude.ai".into(),
            path: "/".into(),
            category: SanctionCategory::Ai,
            accept_401_as_ok: false,
            accept_404_as_ok: false,
        },
        // Gaming
        SanctionTarget {
            name: "Epic Games".into(),
            domain: "store.epicgames.com".into(),
            path: "/".into(),
            category: SanctionCategory::Gaming,
            accept_401_as_ok: false,
            accept_404_as_ok: false,
        },
        SanctionTarget {
            name: "EA".into(),
            domain: "www.ea.com".into(),
            path: "/".into(),
            category: SanctionCategory::Gaming,
            accept_401_as_ok: false,
            accept_404_as_ok: false,
        },
        SanctionTarget {
            name: "Riot Games".into(),
            domain: "auth.riotgames.com".into(),
            path: "/".into(),
            category: SanctionCategory::Gaming,
            accept_401_as_ok: true,
            accept_404_as_ok: true,
        },
        SanctionTarget {
            name: "PlayStation".into(),
            domain: "store.playstation.com".into(),
            path: "/".into(),
            category: SanctionCategory::Gaming,
            accept_401_as_ok: false,
            accept_404_as_ok: false,
        },
        SanctionTarget {
            name: "Battle.net".into(),
            domain: "us.battle.net".into(),
            path: "/".into(),
            category: SanctionCategory::Gaming,
            accept_401_as_ok: false,
            accept_404_as_ok: false,
        },
        // Design & tools
        SanctionTarget {
            name: "Adobe".into(),
            domain: "www.adobe.com".into(),
            path: "/".into(),
            category: SanctionCategory::DesignTools,
            accept_401_as_ok: false,
            accept_404_as_ok: false,
        },
        SanctionTarget {
            name: "JetBrains".into(),
            domain: "www.jetbrains.com".into(),
            path: "/".into(),
            category: SanctionCategory::DesignTools,
            accept_401_as_ok: false,
            accept_404_as_ok: false,
        },
        SanctionTarget {
            name: "Figma".into(),
            domain: "www.figma.com".into(),
            path: "/".into(),
            category: SanctionCategory::DesignTools,
            accept_401_as_ok: false,
            accept_404_as_ok: false,
        },
        SanctionTarget {
            name: "Spotify".into(),
            domain: "open.spotify.com".into(),
            path: "/".into(),
            category: SanctionCategory::DesignTools,
            accept_401_as_ok: false,
            accept_404_as_ok: false,
        },
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SanctionSiteStatus {
    Unblocked,
    GeoBlocked,
    IspFiltered,
    ProxyError,
    Unreachable,
}

impl SanctionSiteStatus {
    pub fn label(self) -> &'static str {
        match self {
            SanctionSiteStatus::Unblocked => "Unblocked",
            SanctionSiteStatus::GeoBlocked => "Geo-blocked",
            SanctionSiteStatus::IspFiltered => "ISP filtered",
            SanctionSiteStatus::ProxyError => "Proxy error",
            SanctionSiteStatus::Unreachable => "Unreachable",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanctionSiteResult {
    pub target_name: String,
    pub domain: String,
    pub category: SanctionCategory,
    pub status: SanctionSiteStatus,
    pub resolved_ip: Option<String>,
    pub is_sni_proxied: bool,
    pub http_status: Option<u16>,
    pub dns_rtt_ms: Option<f64>,
    pub http_rtt_ms: Option<f64>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryCoverage {
    pub category: SanctionCategory,
    pub passed: usize,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanctionServerResult {
    pub server_id: String,
    pub site_results: Vec<SanctionSiteResult>,
    pub unblocked_count: usize,
    pub geo_blocked_count: usize,
    pub total_count: usize,
    pub avg_rtt_ms: Option<f64>,
    pub sni_proxy_detected: bool,
    pub proxy_ips: Vec<String>,
    pub category_coverage: Vec<CategoryCoverage>,
    pub pending: bool,
}

impl SanctionServerResult {
    pub fn pending(server_id: String) -> Self {
        Self {
            server_id,
            site_results: Vec::new(),
            unblocked_count: 0,
            geo_blocked_count: 0,
            total_count: 0,
            avg_rtt_ms: None,
            sni_proxy_detected: false,
            proxy_ips: Vec::new(),
            category_coverage: Vec::new(),
            pending: true,
        }
    }

    pub fn coverage_ratio(&self) -> f32 {
        if self.total_count == 0 {
            0.0
        } else {
            self.unblocked_count as f32 / self.total_count as f32
        }
    }
}

#[derive(Debug, Clone)]
pub enum SanctionScanEvent {
    ServerFinished(SanctionServerResult),
    AllFinished,
}
