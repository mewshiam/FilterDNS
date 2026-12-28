use serde::Deserialize;

use crate::sys::NetworkAdapter;

#[derive(Debug, Deserialize)]
struct RawAdapter {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "InterfaceDescription", default)]
    description: String,
    #[serde(rename = "Status", default)]
    status: String,
    #[serde(rename = "IsDhcp", default)]
    is_dhcp: bool,
    #[serde(rename = "DnsServers", default)]
    dns_servers: Option<serde_json::Value>,
}

/// Parses JSON emitted by PowerShell `ConvertTo-Json`, which returns either a single
/// object `{...}` when 1 adapter matches or an array `[...]` when multiple match.
pub fn parse_powershell_adapters_json(raw: &str) -> Result<Vec<NetworkAdapter>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }

    let items: Vec<RawAdapter> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).map_err(|e| format!("Parse adapter array: {e}"))?
    } else if trimmed.starts_with('{') {
        let single: RawAdapter =
            serde_json::from_str(trimmed).map_err(|e| format!("Parse adapter object: {e}"))?;
        vec![single]
    } else {
        return Err("Unexpected PowerShell JSON output".into());
    };

    Ok(items
        .into_iter()
        .map(|r| {
            let dns_servers = match r.dns_servers {
                Some(serde_json::Value::Array(arr)) => arr
                    .into_iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .filter(|s| !s.trim().is_empty())
                    .collect(),
                Some(serde_json::Value::String(s)) if !s.trim().is_empty() => vec![s],
                _ => Vec::new(),
            };
            NetworkAdapter {
                name: r.name,
                description: r.description,
                status: r.status,
                is_dhcp: r.is_dhcp,
                dns_servers,
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_object_json() {
        let json = r#"{
            "Name": "Wi-Fi",
            "InterfaceDescription": "Intel Wi-Fi 6",
            "Status": "Up",
            "IsDhcp": true,
            "DnsServers": "1.1.1.1"
        }"#;
        let out = parse_powershell_adapters_json(json).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "Wi-Fi");
        assert!(out[0].is_dhcp);
        assert_eq!(out[0].dns_servers, vec!["1.1.1.1"]);
    }

    #[test]
    fn parses_array_json() {
        let json = r#"[
            {"Name": "Ethernet", "InterfaceDescription": "Realtek", "Status": "Up", "IsDhcp": false, "DnsServers": ["9.9.9.9", "149.112.112.112"]},
            {"Name": "Loopback", "InterfaceDescription": "Lo", "Status": "Up", "IsDhcp": true, "DnsServers": null}
        ]"#;
        let out = parse_powershell_adapters_json(json).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].dns_servers, vec!["9.9.9.9", "149.112.112.112"]);
        assert!(out[1].dns_servers.is_empty());
    }
}
