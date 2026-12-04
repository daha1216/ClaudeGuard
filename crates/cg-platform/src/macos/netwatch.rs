//! Native macOS ESTABLISHED TCP connection scanner for leak inspection.
//!
//! Uses `/usr/sbin/lsof -nP -iTCP -sTCP:ESTABLISHED -F pn` to enumerate owning PIDs and
//! remote IPv4/IPv6 endpoints without requiring special entitlements.

use std::net::IpAddr;
use std::process::Command;

use crate::netwatch_win::TcpConn;

/// Enumerates active ESTABLISHED IPv4/IPv6 TCP connections with owning PIDs.
pub fn established_conns() -> Vec<TcpConn> {
    let output = match Command::new("/usr/sbin/lsof")
        .args(["-nP", "-iTCP", "-sTCP:ESTABLISHED", "-F", "pn"])
        .output()
    {
        Ok(o) if o.status.success() || !o.stdout.is_empty() => {
            String::from_utf8_lossy(&o.stdout).into_owned()
        }
        _ => return Vec::new(),
    };
    parse_lsof_tcp_output(&output)
}

/// Pure parser for `lsof -nP -iTCP -sTCP:ESTABLISHED -F pn` output.
pub fn parse_lsof_tcp_output(raw: &str) -> Vec<TcpConn> {
    let mut conns = Vec::new();
    let mut current_pid: Option<u32> = None;

    for line in raw.lines() {
        if let Some(pid_str) = line.strip_prefix('p') {
            current_pid = pid_str.trim().parse::<u32>().ok();
            continue;
        }
        let Some(pid) = current_pid else {
            continue;
        };
        let Some(name) = line.strip_prefix('n') else {
            continue;
        };
        // Format: `<local>->remote` e.g. `192.168.1.3:51234->198.51.100.10:443` or `[::1]:51234->[2001:db8::1]:443`
        let Some((_, remote_part)) = name.split_once("->") else {
            continue;
        };
        if let Some((remote, port)) = parse_host_port(remote_part.trim()) {
            conns.push(TcpConn { pid, remote, port });
        }
    }
    conns
}

fn parse_host_port(raw: &str) -> Option<(IpAddr, u16)> {
    if let Some(rest) = raw.strip_prefix('[') {
        let (ip_str, port_str) = rest.split_once("]:")?;
        let ip: IpAddr = ip_str.parse().ok()?;
        let port: u16 = port_str.parse().ok()?;
        return Some((ip, port));
    }
    let (ip_str, port_str) = raw.rsplit_once(':')?;
    let ip: IpAddr = ip_str.parse().ok()?;
    let port: u16 = port_str.parse().ok()?;
    Some((ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn parses_lsof_ipv4_and_ipv6_established_rows() {
        let sample = "\
p1234
n192.168.1.3:52001->198.51.100.10:443
n[2001:db8::2]:52002->[2001:db8::1]:8443
p5678
n127.0.0.1:52003->127.0.0.1:7890
";
        let rows = parse_lsof_tcp_output(sample);
        assert_eq!(rows.len(), 3);
        assert_eq!(
            rows[0],
            TcpConn {
                pid: 1234,
                remote: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                port: 443,
            }
        );
        assert_eq!(
            rows[1],
            TcpConn {
                pid: 1234,
                remote: IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
                port: 8443,
            }
        );
        assert_eq!(rows[2].pid, 5678);
        assert_eq!(rows[2].port, 7890);
    }
}
