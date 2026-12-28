use crate::sys::{NetworkAdapter, SystemDnsManager};

/// Cross-platform placeholder backend for Linux/macOS builds.
/// Extension points: `resolvectl` / `nmcli` (Linux) and `networksetup` (macOS).
pub struct StubDnsManager;

impl SystemDnsManager for StubDnsManager {
    fn is_elevated(&self) -> bool {
        false
    }

    fn relaunch_elevated(&self) -> Result<(), String> {
        Err("UAC elevation is only supported on Windows".into())
    }

    fn list_adapters(&self) -> Result<Vec<NetworkAdapter>, String> {
        Ok(Vec::new())
    }

    fn apply_plain_dns(
        &self,
        _adapter: &str,
        _primary: &str,
        _secondary: Option<&str>,
    ) -> Result<(), String> {
        Err("System DNS switching is currently implemented for Windows (Linux/macOS planned)".into())
    }

    fn apply_doh_dns(
        &self,
        _adapter: &str,
        _ip: &str,
        _doh_template: &str,
        _secondary: Option<&str>,
    ) -> Result<(), String> {
        Err("Windows 11 DoH registration is only supported on Windows".into())
    }

    fn restore_dhcp(&self, _adapter: &str) -> Result<(), String> {
        Err("Restore DHCP is currently implemented for Windows".into())
    }

    fn flush_dns_cache(&self) -> Result<(), String> {
        Err("Flush DNS is currently implemented for Windows".into())
    }
}
