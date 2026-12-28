use std::os::windows::process::CommandExt;
use std::process::Command;

use crate::sys::win_parse::parse_powershell_adapters_json;
use crate::sys::{NetworkAdapter, SystemDnsManager};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub struct WindowsDnsManager;

fn hidden_cmd(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

fn run_checked(mut cmd: Command, action: &str) -> Result<String, String> {
    let out = cmd
        .output()
        .map_err(|e| format!("{action} failed to spawn: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if !out.status.success() {
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            stdout.trim().to_string()
        };
        return Err(format!("{action} failed: {detail}"));
    }
    Ok(stdout)
}

impl SystemDnsManager for WindowsDnsManager {
    fn is_elevated(&self) -> bool {
        hidden_cmd("net")
            .arg("session")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn relaunch_elevated(&self) -> Result<(), String> {
        let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let escaped = exe.to_string_lossy().replace('\'', "''");
        let ps = format!("Start-Process -FilePath '{escaped}' -Verb RunAs");
        let mut cmd = hidden_cmd("powershell");
        cmd.args(["-NoProfile", "-Command", &ps]);
        let _ = run_checked(cmd, "UAC elevation")?;
        Ok(())
    }

    fn list_adapters(&self) -> Result<Vec<NetworkAdapter>, String> {
        let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$adapters = Get-NetAdapter | Sort-Object -Property @{Expression={if ($_.Status -eq 'Up') {0} else {1}}}, Name | ForEach-Object {
    $ifIndex = $_.ifIndex
    $dns = (Get-DnsClientServerAddress -InterfaceIndex $ifIndex -AddressFamily IPv4).ServerAddresses
    $ipIf = Get-NetIPInterface -InterfaceIndex $ifIndex -AddressFamily IPv4
    $isDhcp = $false
    if ($ipIf -and $ipIf.Dhcp -eq 'Enabled') { $isDhcp = $true }
    [PSCustomObject]@{
        Name = $_.Name
        InterfaceDescription = $_.InterfaceDescription
        Status = [string]$_.Status
        IsDhcp = $isDhcp
        DnsServers = $dns
    }
}
$adapters | ConvertTo-Json -Depth 3 -Compress
"#;
        let mut cmd = hidden_cmd("powershell");
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
        let out = run_checked(cmd, "List adapters")?;
        parse_powershell_adapters_json(&out)
    }

    fn apply_plain_dns(
        &self,
        adapter: &str,
        primary: &str,
        secondary: Option<&str>,
    ) -> Result<(), String> {
        let mut cmd = hidden_cmd("netsh");
        cmd.args([
            "interface",
            "ipv4",
            "set",
            "dns",
            &format!("name={adapter}"),
            "static",
            primary,
            "validate=no",
        ]);
        run_checked(cmd, "Set primary DNS")?;

        if let Some(sec) = secondary.filter(|s| !s.trim().is_empty()) {
            let mut cmd2 = hidden_cmd("netsh");
            cmd2.args([
                "interface",
                "ipv4",
                "add",
                "dns",
                &format!("name={adapter}"),
                sec,
                "index=2",
                "validate=no",
            ]);
            run_checked(cmd2, "Set secondary DNS")?;
        }
        let _ = self.flush_dns_cache();
        Ok(())
    }

    fn apply_doh_dns(
        &self,
        adapter: &str,
        ip: &str,
        doh_template: &str,
        secondary: Option<&str>,
    ) -> Result<(), String> {
        // Register Windows 11 DoH encryption template (update/ignore error if already present)
        let mut reg = hidden_cmd("netsh");
        reg.args([
            "dns",
            "add",
            "encryption",
            &format!("server={ip}"),
            &format!("dohtemplate={doh_template}"),
            "autoupgrade=yes",
            "udpfallback=no",
        ]);
        if reg.output().is_ok() {
            // Also try set encryption in case the IP already had a template
            let mut upd = hidden_cmd("netsh");
            upd.args([
                "dns",
                "set",
                "encryption",
                &format!("server={ip}"),
                &format!("dohtemplate={doh_template}"),
                "autoupgrade=yes",
                "udpfallback=no",
            ]);
            let _ = upd.output();
        }
        self.apply_plain_dns(adapter, ip, secondary)
    }

    fn restore_dhcp(&self, adapter: &str) -> Result<(), String> {
        let mut cmd = hidden_cmd("netsh");
        cmd.args([
            "interface",
            "ipv4",
            "set",
            "dns",
            &format!("name={adapter}"),
            "dhcp",
        ]);
        run_checked(cmd, "Restore DHCP")?;
        let _ = self.flush_dns_cache();
        Ok(())
    }

    fn flush_dns_cache(&self) -> Result<(), String> {
        let mut cmd = hidden_cmd("ipconfig");
        cmd.arg("/flushdns");
        let _ = run_checked(cmd, "Flush DNS")?;
        Ok(())
    }
}
