use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RegionId {
    Global,
    Iran,
    China,
    Russia,
    Turkey,
    Custom,
}

impl RegionId {
    pub const ALL: &'static [RegionId] = &[
        RegionId::Global,
        RegionId::Iran,
        RegionId::China,
        RegionId::Russia,
        RegionId::Turkey,
        RegionId::Custom,
    ];

    pub fn label(self) -> &'static str {
        match self {
            RegionId::Global => "Global",
            RegionId::Iran => "Iran (IR)",
            RegionId::China => "China (CN)",
            RegionId::Russia => "Russia (RU)",
            RegionId::Turkey => "Turkey (TR)",
            RegionId::Custom => "Custom",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionPreset {
    pub id: RegionId,
    pub label: String,
    pub censored_domains: Vec<String>,
    pub sanction_domains: Vec<String>,
    pub safesearch_canary: String,
    pub https_rr_canary: String,
    pub control_domain: String,
    pub sinkhole_prefixes: Vec<String>,
    pub http_block_signatures: Vec<String>,
}

impl RegionPreset {
    pub fn for_region(id: RegionId) -> Self {
        match id {
            RegionId::Global => Self {
                id,
                label: "Global".into(),
                censored_domains: vec![
                    "x.com".into(),
                    "youtube.com".into(),
                    "cloudflare.com".into(),
                ],
                sanction_domains: vec![],
                safesearch_canary: "google.com".into(),
                https_rr_canary: "cloudflare.com".into(),
                control_domain: "example.com".into(),
                sinkhole_prefixes: vec!["10.10.34.".into()],
                http_block_signatures: vec![
                    "nsv1".into(),
                    "nsv2".into(),
                    "mainpolicy".into(),
                    "blockpage".into(),
                ],
            },
            RegionId::Iran => Self {
                id,
                label: "Iran (IR)".into(),
                censored_domains: vec![
                    "x.com".into(),
                    "youtube.com".into(),
                    "telegram.org".into(),
                    "instagram.com".into(),
                ],
                sanction_domains: vec![
                    "registry-1.docker.io".into(),
                    "developer.android.com".into(),
                ],
                safesearch_canary: "google.com".into(),
                https_rr_canary: "cloudflare.com".into(),
                control_domain: "mci.ir".into(),
                sinkhole_prefixes: vec!["10.10.34.".into()],
                http_block_signatures: vec![
                    "nsv1".into(),
                    "nsv2".into(),
                    "mainpolicy".into(),
                    "peyvandha".into(),
                    "<title>zmn</title>".into(),
                    "10.10.34.35".into(),
                ],
            },
            RegionId::China => Self {
                id,
                label: "China (CN)".into(),
                censored_domains: vec![
                    "x.com".into(),
                    "google.com".into(),
                    "youtube.com".into(),
                    "github.com".into(),
                ],
                sanction_domains: vec![],
                safesearch_canary: "google.com".into(),
                https_rr_canary: "cloudflare.com".into(),
                control_domain: "baidu.com".into(),
                sinkhole_prefixes: vec![],
                http_block_signatures: vec!["blockpage".into(), "gfw".into()],
            },
            RegionId::Russia => Self {
                id,
                label: "Russia (RU)".into(),
                censored_domains: vec![
                    "x.com".into(),
                    "instagram.com".into(),
                    "discord.com".into(),
                    "meduza.io".into(),
                ],
                sanction_domains: vec![],
                safesearch_canary: "google.com".into(),
                https_rr_canary: "cloudflare.com".into(),
                control_domain: "ya.ru".into(),
                sinkhole_prefixes: vec![],
                http_block_signatures: vec![
                    "rkn".into(),
                    "warning.rt.ru".into(),
                    "eais".into(),
                    "blockpage".into(),
                ],
            },
            RegionId::Turkey => Self {
                id,
                label: "Turkey (TR)".into(),
                censored_domains: vec![
                    "discord.com".into(),
                    "x.com".into(),
                    "wikipedia.org".into(),
                ],
                sanction_domains: vec![],
                safesearch_canary: "google.com".into(),
                https_rr_canary: "cloudflare.com".into(),
                control_domain: "metu.edu.tr".into(),
                sinkhole_prefixes: vec![],
                http_block_signatures: vec![
                    "btk".into(),
                    "tib".into(),
                    "5651".into(),
                    "blockpage".into(),
                ],
            },
            RegionId::Custom => Self {
                id,
                label: "Custom".into(),
                censored_domains: vec![
                    "x.com".into(),
                    "youtube.com".into(),
                    "telegram.org".into(),
                ],
                sanction_domains: vec!["registry-1.docker.io".into()],
                safesearch_canary: "google.com".into(),
                https_rr_canary: "cloudflare.com".into(),
                control_domain: "example.com".into(),
                sinkhole_prefixes: vec!["10.10.34.".into()],
                http_block_signatures: vec![
                    "nsv1".into(),
                    "nsv2".into(),
                    "mainpolicy".into(),
                    "peyvandha".into(),
                    "blockpage".into(),
                ],
            },
        }
    }
}
