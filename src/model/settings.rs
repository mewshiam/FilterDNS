use std::fs;
use std::path::PathBuf;

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};

use crate::model::dns_server::DnsServer;
use crate::model::region::{RegionId, RegionPreset};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemeMode {
    Dark,
    Light,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub theme: ThemeMode,
    pub selected_region_id: RegionId,
    pub custom_region: RegionPreset,
    pub custom_servers: Vec<DnsServer>,
    pub scan_timeout_ms: u64,
    pub scan_concurrency: usize,
    pub enable_e2e_verify: bool,
    pub proxy_bind_addr: String,
    pub proxy_apply_to_adapter: bool,
    #[serde(default)]
    pub custom_sanction_domains: Vec<String>,
    #[serde(default = "default_true")]
    pub sanction_include_custom_dns: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            theme: ThemeMode::Dark,
            selected_region_id: RegionId::Iran,
            custom_region: RegionPreset::for_region(RegionId::Custom),
            custom_servers: Vec::new(),
            scan_timeout_ms: 3000,
            scan_concurrency: 6,
            enable_e2e_verify: true,
            proxy_bind_addr: "127.0.0.1:53".into(),
            proxy_apply_to_adapter: true,
            custom_sanction_domains: Vec::new(),
            sanction_include_custom_dns: true,
        }
    }
}

impl AppConfig {
    pub fn active_region(&self) -> RegionPreset {
        if self.selected_region_id == RegionId::Custom {
            self.custom_region.clone()
        } else {
            RegionPreset::for_region(self.selected_region_id)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackState {
    pub adapter_name: String,
    pub was_dhcp: bool,
    pub previous_servers: Vec<String>,
}

pub fn config_dir() -> Option<PathBuf> {
    ProjectDirs::from("io", "filterdns", "FilterDNS").map(|d| d.config_dir().to_path_buf())
}

pub fn config_path() -> Option<PathBuf> {
    config_dir().map(|d| d.join("config.json"))
}

pub fn rollback_path() -> Option<PathBuf> {
    config_dir().map(|d| d.join("rollback.json"))
}

pub fn load_config() -> AppConfig {
    let Some(path) = config_path() else {
        return AppConfig::default();
    };
    let Ok(raw) = fs::read_to_string(path) else {
        return AppConfig::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_config(cfg: &AppConfig) -> Result<(), String> {
    let Some(path) = config_path() else {
        return Err("Could not determine OS config directory".into());
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Create config dir failed: {e}"))?;
    }
    let json = serde_json::to_string_pretty(cfg).map_err(|e| format!("Serialize config: {e}"))?;
    fs::write(path, json).map_err(|e| format!("Write config failed: {e}"))
}

pub fn load_rollback() -> Option<RollbackState> {
    let path = rollback_path()?;
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn save_rollback(state: &RollbackState) -> Result<(), String> {
    let Some(path) = rollback_path() else {
        return Err("Could not determine OS config directory".into());
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Create config dir failed: {e}"))?;
    }
    let json = serde_json::to_string_pretty(state).map_err(|e| format!("Serialize rollback: {e}"))?;
    fs::write(path, json).map_err(|e| format!("Write rollback failed: {e}"))
}

pub fn clear_rollback() {
    if let Some(path) = rollback_path() {
        let _ = fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_round_trip() {
        let state = RollbackState {
            adapter_name: "Wi-Fi".into(),
            was_dhcp: false,
            previous_servers: vec!["1.1.1.1".into(), "8.8.8.8".into()],
        };
        let json = serde_json::to_string(&state).unwrap();
        let parsed: RollbackState = serde_json::from_str(&json).unwrap();
        assert_eq!(state, parsed);
    }
}
