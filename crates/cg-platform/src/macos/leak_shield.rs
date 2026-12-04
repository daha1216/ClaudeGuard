//! Native macOS 4-Vector Leak Shield backed by the shared `com.claudeguard` PF anchor.
//!
//! Maps directly to `leak_shield_win.rs` semantics:
//! 1. QUIC / HTTP3 (`UDP:443`)
//! 2. Cleartext direct DNS (`UDP/TCP:53`) & Public DoH/DoT (`443`/`853`)
//! 3. Direct Global IPv6 (`2000::/3`, `64:ff9b::/96`)

use std::path::PathBuf;

use cg_protocol::LeakShieldStatus;

use crate::macos::firewall_pf::{shared_pf_engine, ShieldVectorFlags};
use crate::traits::PlatformResult;

fn summarize_macos_shield(flags: ShieldVectorFlags, active_rules: usize) -> String {
    if !flags.any() {
        return "防漏护盾未开启".to_string();
    }
    let mut parts = Vec::new();
    if flags.block_quic {
        parts.push("QUIC");
    }
    if flags.block_dns_doh {
        parts.push("DNS/DoH");
    }
    if flags.block_ipv6 {
        parts.push("IPv6");
    }
    format!(
        "已阻断 {}（PF 锚点 {} 条规则生效）",
        parts.join(" + "),
        active_rules
    )
}

fn status_from_flags(flags: ShieldVectorFlags) -> LeakShieldStatus {
    let active_rules = flags.active_rule_count();
    LeakShieldStatus {
        enabled: flags.any(),
        quic_blocked: flags.block_quic,
        dns_doh_blocked: flags.block_dns_doh,
        ipv6_blocked: flags.block_ipv6,
        active_rules,
        summary: summarize_macos_shield(flags, active_rules),
    }
}

/// Synchronize macOS PF 4-vector leak shield rules idempotently.
pub fn sync_leak_shield(
    _app_paths: &[PathBuf],
    block_quic: bool,
    block_dns_doh: bool,
    block_ipv6: bool,
) -> PlatformResult<LeakShieldStatus> {
    let desired = ShieldVectorFlags {
        block_quic,
        block_dns_doh,
        block_ipv6,
    };
    let applied = shared_pf_engine().set_shield_flags(desired)?;
    Ok(status_from_flags(applied))
}

/// Clear all active macOS PF leak shield rules.
pub fn clear_leak_shield() -> PlatformResult<usize> {
    shared_pf_engine().clear_shield()
}

/// Inspect live macOS PF leak shield status.
pub fn inspect_leak_shield() -> LeakShieldStatus {
    status_from_flags(shared_pf_engine().shield_flags())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarizes_disabled_and_enabled_vectors() {
        let off = status_from_flags(ShieldVectorFlags::default());
        assert!(!off.enabled);
        assert_eq!(off.active_rules, 0);

        let on = status_from_flags(ShieldVectorFlags {
            block_quic: true,
            block_dns_doh: true,
            block_ipv6: false,
        });
        assert!(on.enabled);
        assert!(on.quic_blocked);
        assert!(on.dns_doh_blocked);
        assert!(!on.ipv6_blocked);
        assert!(on.active_rules > 10);
        assert!(on.summary.contains("QUIC + DNS/DoH"));
    }
}
