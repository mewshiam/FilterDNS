pub mod win_parse;

#[cfg(target_os = "windows")]
pub mod windows;
#[cfg(not(target_os = "windows"))]
pub mod stub;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkAdapter {
    pub name: String,
    pub description: String,
    pub status: String,
    pub is_dhcp: bool,
    pub dns_servers: Vec<String>,
}

impl NetworkAdapter {
    pub fn display_dns(&self) -> String {
        if self.is_dhcp && self.dns_servers.is_empty() {
            "DHCP (Automatic)".into()
        } else if self.dns_servers.is_empty() {
            "None".into()
        } else if self.is_dhcp {
            format!("{} (DHCP)", self.dns_servers.join(", "))
        } else {
            self.dns_servers.join(", ")
        }
    }
}

pub trait SystemDnsManager: Send + Sync {
    fn is_elevated(&self) -> bool;
    fn relaunch_elevated(&self) -> Result<(), String>;
    fn list_adapters(&self) -> Result<Vec<NetworkAdapter>, String>;
    fn apply_plain_dns(
        &self,
        adapter: &str,
        primary: &str,
        secondary: Option<&str>,
    ) -> Result<(), String>;
    fn apply_doh_dns(
        &self,
        adapter: &str,
        ip: &str,
        doh_template: &str,
        secondary: Option<&str>,
    ) -> Result<(), String>;
    fn restore_dhcp(&self, adapter: &str) -> Result<(), String>;
    fn flush_dns_cache(&self) -> Result<(), String>;
}

pub fn default_manager() -> Box<dyn SystemDnsManager> {
    #[cfg(target_os = "windows")]
    {
        Box::new(windows::WindowsDnsManager)
    }
    #[cfg(not(target_os = "windows"))]
    {
        Box::new(stub::StubDnsManager)
    }
}
