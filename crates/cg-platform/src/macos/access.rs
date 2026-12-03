//! Native macOS access path inspection (`scutil --proxy` + `getifaddrs` `utun*` + route table).
//!
//! Distinguishes real proxy/VPN TUN interfaces (e.g. Mihomo/Clash/sing-box/Surge `198.18.0.0/15`
//! or full-tunnel split routes) from Apple system `utun*` interfaces and split-tunnel mesh VPNs
//! like Tailscale (`100.64.0.0/10`).

use std::collections::HashMap;
use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;

use crate::access_win::{AccessEvidenceRaw, AccessInfo, AccessPath};

/// Reads macOS system proxy configuration via `/usr/sbin/scutil --proxy`.
pub fn read_proxy_evidence() -> AccessEvidenceRaw {
    let output = match Command::new("/usr/sbin/scutil").arg("--proxy").output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => return AccessEvidenceRaw::default(),
    };
    parse_scutil_proxy_output(&output)
}

/// Pure parser for `scutil --proxy` dictionary output.
pub fn parse_scutil_proxy_output(raw: &str) -> AccessEvidenceRaw {
    let mut kv: HashMap<String, String> = HashMap::new();
    let mut exceptions: Vec<String> = Vec::new();
    let mut in_exceptions = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("ExceptionsList") && trimmed.contains('{') {
            in_exceptions = true;
            continue;
        }
        if in_exceptions {
            if trimmed == "}" {
                in_exceptions = false;
                continue;
            }
            if let Some((_, val)) = trimmed.split_once(':') {
                let v = val.trim();
                if !v.is_empty() {
                    exceptions.push(v.to_string());
                }
            }
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            kv.insert(k.trim().to_string(), v.trim().to_string());
        }
    }

    let flag = |key: &str| kv.get(key).is_some_and(|v| v == "1");
    let http_on = flag("HTTPEnable");
    let https_on = flag("HTTPSEnable");
    let socks_on = flag("SOCKSEnable");
    let pac_on = flag("ProxyAutoConfigEnable");

    let host_port = |h_key: &str, p_key: &str| -> Option<String> {
        let h = kv.get(h_key)?.trim();
        let p = kv.get(p_key)?.trim();
        if h.is_empty() || p.is_empty() || p == "0" {
            return None;
        }
        if h.contains(':') && !h.starts_with('[') {
            Some(format!("[{h}]:{p}"))
        } else {
            Some(format!("{h}:{p}"))
        }
    };

    let server = if http_on {
        host_port("HTTPProxy", "HTTPPort")
            .or_else(|| https_on.then(|| host_port("HTTPSProxy", "HTTPSPort")).flatten())
    } else if https_on {
        host_port("HTTPSProxy", "HTTPSPort")
    } else if socks_on {
        host_port("SOCKSProxy", "SOCKSPort").map(|hp| format!("socks={hp}"))
    } else {
        None
    };

    let autoconfig = if pac_on {
        kv.get("ProxyAutoConfigURLString")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    let overrides = if exceptions.is_empty() {
        None
    } else {
        Some(exceptions.join(";"))
    };

    AccessEvidenceRaw {
        enable: (http_on || https_on || socks_on) && server.is_some(),
        server,
        autoconfig,
        overrides,
    }
}

/// Enumerates UP+RUNNING `utun*` interfaces with their assigned IPv4 addresses via `getifaddrs`.
fn list_up_utun_ipv4s() -> Vec<(String, Ipv4Addr)> {
    let mut results = Vec::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 || ifap.is_null() {
        return results;
    }
    let mut cur = ifap;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
            let flags = ifa.ifa_flags as i32;
            let is_up_running = (flags & libc::IFF_UP) != 0 && (flags & libc::IFF_RUNNING) != 0;
            if is_up_running {
                let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
                    .to_string_lossy()
                    .into_owned();
                if name.starts_with("utun") {
                    let sa_family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
                    if sa_family == libc::AF_INET {
                        let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() {
                            results.push((name, ip));
                        }
                    }
                }
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(ifap) };
    results
}

fn is_fake_ip_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 198 && (o[1] == 18 || o[1] == 19)
}

fn is_cgnat_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0xC0) == 64
}

/// Checks `netstat -rn -f inet` to see which `utun*` interface carries default / split-default routes.
fn detect_routed_utun_from_netstat() -> Option<String> {
    let output = Command::new("/usr/sbin/netstat")
        .args(["-rn", "-f", "inet"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_routed_utun_from_netstat(&stdout)
}

pub fn parse_routed_utun_from_netstat(raw: &str) -> Option<String> {
    let mut split_counts: HashMap<String, usize> = HashMap::new();
    let mut fakeip_gw_iface: Option<String> = None;

    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let dest = cols[0];
        let gw = cols[1];
        let netif = cols[3];
        if !netif.starts_with("utun") {
            continue;
        }
        // Fake-IP gateway (`198.18.x.x` / `198.19.x.x`) carrying public prefixes = proxy TUN.
        if let Ok(IpAddr::V4(gw_ip)) = gw.parse::<IpAddr>() {
            if is_fake_ip_v4(gw_ip) {
                fakeip_gw_iface = Some(netif.to_string());
            }
        }
        if matches!(
            dest,
            "0/1" | "128.0/1" | "1/8" | "1" | "2/7" | "4/6" | "8/7" | "16/4" | "32/3" | "64/3"
        ) {
            *split_counts.entry(netif.to_string()).or_insert(0) += 1;
        }
    }

    if let Some(iface) = fakeip_gw_iface {
        return Some(iface);
    }
    split_counts
        .into_iter()
        .filter(|(_, count)| *count >= 2)
        .max_by_key(|(_, count)| *count)
        .map(|(iface, _)| iface)
}

/// Detects an active routed proxy/VPN TUN adapter on macOS (e.g. `utun12 (198.18.0.1)`).
pub fn detect_tun_adapter() -> Option<String> {
    let utuns = list_up_utun_ipv4s();
    // 1. Highest confidence: utun with 198.18.0.0/15 Fake-IP address (Mihomo/Clash/sing-box/Surge).
    if let Some((name, ip)) = utuns.iter().find(|(_, ip)| is_fake_ip_v4(*ip)) {
        return Some(format!("{name} ({ip})"));
    }
    // 2. Route-verified utun carrying full split-default routes.
    if let Some(routed) = detect_routed_utun_from_netstat() {
        if let Some((name, ip)) = utuns.iter().find(|(n, _)| *n == routed) {
            return Some(format!("{name} ({ip})"));
        }
        return Some(routed);
    }
    // 3. Non-CGNAT utun with an assigned IPv4 (excludes Tailscale 100.64.0.0/10 and bare Apple utuns).
    utuns
        .into_iter()
        .find(|(_, ip)| !is_cgnat_v4(*ip))
        .map(|(name, ip)| format!("{name} ({ip})"))
}

/// Inspects the resolved macOS egress access path combining `scutil --proxy` + `utun*` TUN detection.
pub fn inspect_access_path(monitored_hosts: &[String]) -> (AccessPath, AccessInfo) {
    if let Some(adapter) = detect_tun_adapter() {
        let path = AccessPath::Tun { adapter };
        let info = AccessInfo::from(&path);
        return (path, info);
    }

    let raw = read_proxy_evidence();
    if raw.enable {
        if let Some(ref srv) = raw.server {
            if let Some(bypass) = find_sensitive_bypass(raw.overrides.as_deref(), monitored_hosts) {
                let path = AccessPath::Unknown {
                    reason: format!("系统代理绕过列表包含受保护域名（{bypass}）"),
                };
                let info = AccessInfo::from(&path);
                return (path, info);
            }
            let addr = srv
                .strip_prefix("socks=")
                .unwrap_or(srv)
                .trim()
                .to_string();
            let path = AccessPath::SystemProxy { addr };
            let info = AccessInfo::from(&path);
            return (path, info);
        }
    }

    if let Some(pac) = raw.autoconfig {
        let path = AccessPath::Unknown {
            reason: format!("检测到 PAC 自动代理脚本（{pac}），请改用 TUN 或明确 HTTP 代理"),
        };
        let info = AccessInfo::from(&path);
        return (path, info);
    }

    let path = AccessPath::Uncovered;
    let info = AccessInfo::from(&path);
    (path, info)
}

fn find_sensitive_bypass(overrides: Option<&str>, monitored_hosts: &[String]) -> Option<String> {
    let raw = overrides?;
    let sensitive = [
        "anthropic.com",
        "claude.ai",
        "openai.com",
        "chatgpt.com",
        "googleapis.com",
    ];
    for entry in raw.split([';', ',']) {
        let e = entry.trim().trim_start_matches("*.").to_ascii_lowercase();
        if e.is_empty() {
            continue;
        }
        if sensitive.iter().any(|s| e == *s || e.ends_with(&format!(".{s}"))) {
            return Some(e);
        }
        for host in monitored_hosts {
            let h = host.trim().to_ascii_lowercase();
            if !h.is_empty() && (h == e || h.ends_with(&format!(".{e}"))) {
                return Some(e);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scutil_proxy_http_and_exceptions() {
        let sample = r#"
<dictionary> {
  ExceptionsList : <array> {
    0 : 127.0.0.1
    1 : localhost
    2 : *.local
  }
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
  ProxyAutoConfigEnable : 0
}
"#;
        let ev = parse_scutil_proxy_output(sample);
        assert!(ev.enable);
        assert_eq!(ev.server.as_deref(), Some("127.0.0.1:7890"));
        assert_eq!(ev.overrides.as_deref(), Some("127.0.0.1;localhost;*.local"));
    }

    #[test]
    fn parses_netstat_prefers_fakeip_tun_over_tailscale() {
        let sample = r#"
Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScg                 en0
default            link#21            UCSIg               utun2
1                  198.18.0.1         UGSc               utun12
2/7                198.18.0.1         UGSc               utun12
100.64/10          link#21            UCS                 utun2
"#;
        assert_eq!(
            parse_routed_utun_from_netstat(sample).as_deref(),
            Some("utun12")
        );
    }
}
