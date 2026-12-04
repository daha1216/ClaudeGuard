//! Native macOS Packet Filter (`pf`) firewall engine via `mullvad/pfctl-rs` (`/dev/pf` ioctl).
//!
//! Design principles (derived from Mullvad VPN's macOS firewall implementation):
//! - Uses a dedicated dynamic anchor (`com.claudeguard`) without ever modifying `/etc/pf.conf`.
//! - Persists `pf_was_enabled` before enabling PF so teardown/WAL recovery restores the host's
//!   original PF state without disabling a pre-existing firewall.
//! - Compiles rules in strict Mullvad order:
//!   1. Loopback (`lo0`) pass-quick (keeps local proxies, IPC sockets, and localhost alive).
//!   2. DHCP (UDP 67/68) and IPv6 NDP (ICMPv6) pass-quick (keeps network leases intact).
//!   3. Active proxy TUN interface (`utun*` carrying `198.18.0.0/15`) pass-quick when shield is active.
//!   4. 4-Vector Leak Shield rules (QUIC UDP:443, direct DNS 53, public DoH/DoT 443/853, global IPv6).
//!   5. Global cut (`Drop(Return)` outbound quick + `Drop(Drop)` inbound quick) when armed.
//! - Selectively flushes non-loopback PF states on global cut so existing direct TCP connections
//!   are severed immediately while local proxy/loopback connections stay intact.
//! - Supports `CG_PF_DEBUG=1` to attach `pflog0` logging to drop rules for diagnostics.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use pfctl::{
    AddrFamily, AnchorChange, AnchorKind, Direction, DropAction, Endpoint, FilterRule,
    FilterRuleAction, FilterRuleBuilder, Ip, PfCtl, Port, Proto, RuleLog, RuleLogSet, RulesetKind,
    State,
};
use serde::{Deserialize, Serialize};

use crate::firewall_com::{
    build_coverage, duplicate_rule_indices, normalize_program_path, rule_matches_spec,
    CUT_ALL_RULE, LOCKDOWN_RULE_PREFIX,
};
use crate::traits::{
    Coverage, FirewallEngine, FirewallProfileStatus, FirewallRuleRecord, FirewallRuleSpec,
    PlatformError, PlatformResult, RemoveReport, RuleAction, FW_PROFILE_ALL,
};

/// Dedicated PF anchor name owned exclusively by ClaudeGuard.
pub const PF_ANCHOR_NAME: &str = "com.claudeguard";

/// Public DoH / DoT IPv4 resolvers blocked when DNS/DoH shield is active (matches `leak_shield_win.rs`).
pub const PUBLIC_DOH_IPV4: &[Ipv4Addr] = &[
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(1, 0, 0, 1),
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(8, 8, 4, 4),
    Ipv4Addr::new(9, 9, 9, 9),
    Ipv4Addr::new(149, 112, 112, 112),
    Ipv4Addr::new(223, 5, 5, 5),
    Ipv4Addr::new(223, 6, 6, 6),
    Ipv4Addr::new(119, 29, 29, 29),
    Ipv4Addr::new(94, 140, 14, 14),
];

/// Public DoH / DoT IPv6 resolvers blocked when DNS/DoH shield is active (matches `leak_shield_win.rs`).
pub const PUBLIC_DOH_IPV6: &[Ipv6Addr] = &[
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001),
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844),
    Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x00fe),
];

/// 4-vector leak shield flags tracked inside the shared PF anchor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldVectorFlags {
    pub block_quic: bool,
    pub block_dns_doh: bool,
    pub block_ipv6: bool,
}

impl ShieldVectorFlags {
    pub fn any(self) -> bool {
        self.block_quic || self.block_dns_doh || self.block_ipv6
    }

    pub fn active_rule_count(self) -> usize {
        let mut count = 0usize;
        if self.block_quic {
            count += 1;
        }
        if self.block_dns_doh {
            // Direct UDP:53 + TCP:53 + DoH/DoT TCP/UDP 443 & 853 across IPv4/IPv6 resolvers
            count += 2 + (PUBLIC_DOH_IPV4.len() + PUBLIC_DOH_IPV6.len()) * 4;
        }
        if self.block_ipv6 {
            // 2000::/3 + 64:ff9b::/96
            count += 2;
        }
        count
    }
}

/// On-disk state persisted alongside the WAL so crash recovery restores the host's original PF state.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedPfState {
    pf_was_enabled: bool,
    anchor_active: bool,
}

#[derive(Debug, Default)]
struct PfPolicyState {
    managed_rules: Vec<FirewallRuleRecord>,
    shield: ShieldVectorFlags,
    pf_was_enabled: Option<bool>,
    anchor_active: bool,
}

impl PfPolicyState {
    fn has_global_cut(&self) -> bool {
        self.managed_rules.iter().any(|r| {
            r.enabled
                && r.action == RuleAction::Block
                && (r.name.eq_ignore_ascii_case(CUT_ALL_RULE) || r.program.trim().is_empty())
        })
    }

    fn has_lockdown(&self) -> bool {
        self.managed_rules.iter().any(|r| {
            r.enabled
                && r.action == RuleAction::Block
                && r.name
                    .to_ascii_lowercase()
                    .starts_with(&LOCKDOWN_RULE_PREFIX.to_ascii_lowercase())
        })
    }

    fn has_any_active_policy(&self) -> bool {
        self.has_global_cut() || self.has_lockdown() || self.shield.any()
    }
}

/// Shared singleton PF engine used by both `MacosPlatformDriver` and `macos::leak_shield`.
pub fn shared_pf_engine() -> &'static MacosPfFirewallEngine {
    static ENGINE: OnceLock<MacosPfFirewallEngine> = OnceLock::new();
    ENGINE.get_or_init(MacosPfFirewallEngine::new)
}

/// Native macOS Packet Filter (`pfctl-rs`) implementation of [`FirewallEngine`].
#[derive(Debug)]
pub struct MacosPfFirewallEngine {
    state: Mutex<PfPolicyState>,
}

impl Default for MacosPfFirewallEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl MacosPfFirewallEngine {
    pub fn new() -> Self {
        let mut initial = PfPolicyState::default();
        if let Some(persisted) = load_persisted_pf_state() {
            initial.pf_was_enabled = Some(persisted.pf_was_enabled);
            initial.anchor_active = persisted.anchor_active;
        }
        Self {
            state: Mutex::new(initial),
        }
    }

    /// Update the 4-vector leak shield flags inside the shared `com.claudeguard` anchor.
    pub fn set_shield_flags(&self, flags: ShieldVectorFlags) -> PlatformResult<ShieldVectorFlags> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PlatformError::Io("PF policy mutex poisoned".to_string()))?;
        let prev = guard.shield;
        guard.shield = flags;
        if let Err(err) = self.apply_policy_locked(&mut guard, false) {
            guard.shield = prev;
            return Err(err);
        }
        Ok(guard.shield)
    }

    /// Read current 4-vector leak shield flags.
    pub fn shield_flags(&self) -> ShieldVectorFlags {
        self.state
            .lock()
            .map(|g| g.shield)
            .unwrap_or_default()
    }

    /// Clear only the 4-vector leak shield rules, preserving any active global cut / lockdown rules.
    pub fn clear_shield(&self) -> PlatformResult<usize> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PlatformError::Io("PF policy mutex poisoned".to_string()))?;
        let removed = guard.shield.active_rule_count();
        if removed == 0 && !guard.anchor_active {
            return Ok(0);
        }
        let prev = guard.shield;
        guard.shield = ShieldVectorFlags::default();
        if let Err(err) = self.apply_policy_locked(&mut guard, false) {
            guard.shield = prev;
            return Err(err);
        }
        Ok(removed)
    }

    /// Reconcile the kernel PF anchor with `guard`.
    fn apply_policy_locked(
        &self,
        guard: &mut PfPolicyState,
        flush_states_on_cut: bool,
    ) -> PlatformResult<()> {
        let active = guard.has_any_active_policy();
        let mut pf = open_pfctl()?;

        if !active {
            return teardown_pf_anchor(&mut pf, guard);
        }

        // Capture host PF enabled state before we ever enable PF ourselves.
        if guard.pf_was_enabled.is_none() {
            let was_enabled = pf
                .is_enabled()
                .map_err(|e| map_pf_error("query PF enabled state", e))?;
            guard.pf_was_enabled = Some(was_enabled);
            persist_pf_state(&PersistedPfState {
                pf_was_enabled: was_enabled,
                anchor_active: true,
            });
        }

        pf.try_enable()
            .map_err(|e| map_pf_error("enable PF", e))?;
        pf.try_add_anchor(PF_ANCHOR_NAME, AnchorKind::Filter)
            .map_err(|e| map_pf_error("add PF filter anchor", e))?;

        let global_cut = guard.has_global_cut() || guard.has_lockdown();
        let tun_iface = if !global_cut && guard.shield.any() {
            detect_proxy_tun_ifname()
        } else {
            None
        };
        let debug_log = pf_debug_logging_enabled();

        let rules = compile_pf_rules(global_cut, guard.shield, tun_iface.as_deref(), debug_log)
            .map_err(|e| PlatformError::Io(format!("failed to build PF rules: {e}")))?;

        let mut change = AnchorChange::new();
        change.set_filter_rules(rules);
        pf.set_rules(PF_ANCHOR_NAME, change)
            .map_err(|e| map_pf_error("commit PF anchor ruleset", e))?;

        guard.anchor_active = true;
        persist_pf_state(&PersistedPfState {
            pf_was_enabled: guard.pf_was_enabled.unwrap_or(false),
            anchor_active: true,
        });

        if global_cut && flush_states_on_cut {
            let _ = flush_non_loopback_states(&mut pf);
        }

        Ok(())
    }
}

impl FirewallEngine for MacosPfFirewallEngine {
    fn engine_name(&self) -> &'static str {
        "macos-pf-anchor"
    }

    fn profile_status(&self) -> PlatformResult<FirewallProfileStatus> {
        let enabled = match PfCtl::new() {
            Ok(mut pf) => pf.is_enabled().unwrap_or(false),
            Err(_) => {
                // Non-root callers cannot open `/dev/pf`; report false without failing status reads.
                false
            }
        };
        Ok(FirewallProfileStatus {
            domain_enabled: enabled,
            private_enabled: enabled,
            public_enabled: enabled,
        })
    }

    fn ensure_profiles_enabled(&self) -> PlatformResult<bool> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PlatformError::Io("PF policy mutex poisoned".to_string()))?;
        let mut pf = open_pfctl()?;
        if guard.pf_was_enabled.is_none() {
            let was_enabled = pf
                .is_enabled()
                .map_err(|e| map_pf_error("query PF enabled state", e))?;
            guard.pf_was_enabled = Some(was_enabled);
            persist_pf_state(&PersistedPfState {
                pf_was_enabled: was_enabled,
                anchor_active: guard.anchor_active,
            });
        }
        pf.try_enable()
            .map_err(|e| map_pf_error("enable PF", e))?;
        Ok(true)
    }

    fn enumerate_rules(&self, prefix: &str) -> PlatformResult<Vec<FirewallRuleRecord>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| PlatformError::Io("PF policy mutex poisoned".to_string()))?;
        let prefix_lower = prefix.trim().to_ascii_lowercase();
        let mut rules: Vec<FirewallRuleRecord> = guard
            .managed_rules
            .iter()
            .filter(|r| {
                prefix_lower.is_empty()
                    || r.name.trim().to_ascii_lowercase().starts_with(&prefix_lower)
            })
            .cloned()
            .collect();

        // Crash-recovery path: if `pf_state.json` reports an active anchor from a prior
        // process crash while in-memory `managed_rules` is empty, expose a synthetic
        // `ClaudeGuard Cut All` record so WAL `heal_on_startup` / `--restore` deterministically
        // invokes `remove_rules_by_name` and tears down the orphaned kernel PF anchor.
        if rules.is_empty()
            && guard.anchor_active
            && (prefix_lower.is_empty()
                || CUT_ALL_RULE
                    .to_ascii_lowercase()
                    .starts_with(&prefix_lower))
        {
            rules.push(FirewallRuleRecord {
                name: CUT_ALL_RULE.to_string(),
                program: String::new(),
                direction: crate::traits::RuleDirection::Outbound,
                action: RuleAction::Block,
                enabled: true,
                profiles: FW_PROFILE_ALL,
            });
        }
        Ok(rules)
    }

    fn dedupe_rules(&self, prefix: &str) -> PlatformResult<usize> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PlatformError::Io("PF policy mutex poisoned".to_string()))?;
        let prefix_lower = prefix.trim().to_ascii_lowercase();
        let matching: Vec<FirewallRuleRecord> = guard
            .managed_rules
            .iter()
            .filter(|r| {
                prefix_lower.is_empty()
                    || r.name.trim().to_ascii_lowercase().starts_with(&prefix_lower)
            })
            .cloned()
            .collect();
        let dup_indices: HashSet<usize> = duplicate_rule_indices(&matching).into_iter().collect();
        if dup_indices.is_empty() {
            return Ok(0);
        }
        let mut match_idx = 0usize;
        let mut removed = 0usize;
        guard.managed_rules.retain(|r| {
            let is_match = prefix_lower.is_empty()
                || r.name.trim().to_ascii_lowercase().starts_with(&prefix_lower);
            if !is_match {
                return true;
            }
            let drop_this = dup_indices.contains(&match_idx);
            match_idx += 1;
            if drop_this {
                removed += 1;
            }
            !drop_this
        });
        Ok(removed)
    }

    fn ensure_rules(&self, desired: &[FirewallRuleSpec]) -> PlatformResult<Coverage> {
        if desired.is_empty() {
            return Ok(Coverage::default());
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PlatformError::Io("PF policy mutex poisoned".to_string()))?;

        let prev_rules = guard.managed_rules.clone();
        let mut added = 0usize;
        for spec in desired {
            let already = guard
                .managed_rules
                .iter()
                .any(|rec| rule_matches_spec(rec, spec));
            if !already {
                guard.managed_rules.push(FirewallRuleRecord {
                    name: spec.name.clone(),
                    program: spec
                        .program
                        .as_ref()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    direction: spec.direction,
                    action: spec.action,
                    enabled: spec.enabled,
                    profiles: if spec.profiles == 0 {
                        FW_PROFILE_ALL
                    } else {
                        spec.profiles
                    },
                });
                added += 1;
            }
        }

        let flush_cut = desired
            .iter()
            .any(|s| s.name.eq_ignore_ascii_case(CUT_ALL_RULE) || s.program.is_none());

        if let Err(err) = self.apply_policy_locked(&mut guard, flush_cut) {
            guard.managed_rules = prev_rules;
            return Err(err);
        }

        let cov = build_coverage(Some(&guard.managed_rules), desired, added);
        Ok(cov)
    }

    fn remove_rules_by_name(&self, names: &[String]) -> PlatformResult<RemoveReport> {
        if names.is_empty() {
            return Ok(RemoveReport {
                removed: 0,
                remaining: 0,
                query_ok: true,
            });
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PlatformError::Io("PF policy mutex poisoned".to_string()))?;

        let target_set: HashSet<String> = names
            .iter()
            .map(|n| n.trim().to_ascii_lowercase())
            .collect();
        let prev_rules = guard.managed_rules.clone();
        let before = guard.managed_rules.len();
        guard
            .managed_rules
            .retain(|r| !target_set.contains(&r.name.trim().to_ascii_lowercase()));
        let removed = before.saturating_sub(guard.managed_rules.len());

        // Only talk to `/dev/pf` if something changed or an anchor is persisted active.
        if removed > 0 || guard.anchor_active {
            if let Err(err) = self.apply_policy_locked(&mut guard, false) {
                guard.managed_rules = prev_rules;
                return Err(err);
            }
        }

        let remaining = guard
            .managed_rules
            .iter()
            .filter(|r| target_set.contains(&r.name.trim().to_ascii_lowercase()))
            .count();
        Ok(RemoveReport {
            removed,
            remaining,
            query_ok: true,
        })
    }

    fn remove_rules_with_prefix(&self, prefix: &str) -> PlatformResult<RemoveReport> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PlatformError::Io("PF policy mutex poisoned".to_string()))?;

        let prefix_lower = prefix.trim().to_ascii_lowercase();
        let prev_rules = guard.managed_rules.clone();
        let before = guard.managed_rules.len();
        guard.managed_rules.retain(|r| {
            !prefix_lower.is_empty()
                && !r.name.trim().to_ascii_lowercase().starts_with(&prefix_lower)
        });
        let removed = before.saturating_sub(guard.managed_rules.len());

        // If removing all `ClaudeGuard` rules (e.g. Flow B / WAL recovery), also clear shield flags
        // when the prefix covers the entire ClaudeGuard namespace.
        let prev_shield = guard.shield;
        if prefix_lower == "claudeguard" {
            guard.shield = ShieldVectorFlags::default();
        }

        if removed > 0 || guard.anchor_active || prev_shield != guard.shield {
            if let Err(err) = self.apply_policy_locked(&mut guard, false) {
                guard.managed_rules = prev_rules;
                guard.shield = prev_shield;
                return Err(err);
            }
        }

        let remaining = guard
            .managed_rules
            .iter()
            .filter(|r| {
                prefix_lower.is_empty()
                    || r.name.trim().to_ascii_lowercase().starts_with(&prefix_lower)
            })
            .count();
        Ok(RemoveReport {
            removed,
            remaining,
            query_ok: true,
        })
    }
}

/// Pure compiler turning high-level ClaudeGuard policy into ordered `pfctl::FilterRule` entries.
///
/// Kept pure so unit tests can verify exact Mullvad rule ordering and coverage without root.
pub fn compile_pf_rules(
    global_cut: bool,
    shield: ShieldVectorFlags,
    tun_iface: Option<&str>,
    debug_log: bool,
) -> Result<Vec<FilterRule>, pfctl::Error> {
    let mut rules = Vec::new();
    let drop_log = if debug_log {
        RuleLogSet::from(RuleLog::ExcludeMatchingState)
    } else {
        RuleLogSet::default()
    };

    // 1. Always allow loopback traffic (local proxy 127.0.0.1:*, IPC, dev servers).
    rules.push(
        FilterRuleBuilder::default()
            .action(FilterRuleAction::Pass)
            .quick(true)
            .interface("lo0")
            .build()?,
    );

    // 2. Always allow DHCP (IPv4 UDP 67/68) and IPv6 NDP (ICMPv6) so host NIC leases never break.
    rules.push(
        FilterRuleBuilder::default()
            .action(FilterRuleAction::Pass)
            .direction(Direction::Out)
            .quick(true)
            .af(AddrFamily::Ipv4)
            .proto(Proto::Udp)
            .from(Endpoint::from(Port::from(68u16)))
            .to(Endpoint::from(Port::from(67u16)))
            .build()?,
    );
    rules.push(
        FilterRuleBuilder::default()
            .action(FilterRuleAction::Pass)
            .direction(Direction::In)
            .quick(true)
            .af(AddrFamily::Ipv4)
            .proto(Proto::Udp)
            .from(Endpoint::from(Port::from(67u16)))
            .to(Endpoint::from(Port::from(68u16)))
            .build()?,
    );
    rules.push(
        FilterRuleBuilder::default()
            .action(FilterRuleAction::Pass)
            .quick(true)
            .af(AddrFamily::Ipv6)
            .proto(Proto::IcmpV6)
            .build()?,
    );

    // 3. Global cut / lockdown takes precedence over per-vector shield rules.
    if global_cut {
        // Outbound: Drop(Return) sends TCP RST / ICMP unreachable for fast fail-closed detection.
        rules.push(
            FilterRuleBuilder::default()
                .action(FilterRuleAction::Drop(DropAction::Return))
                .direction(Direction::Out)
                .quick(true)
                .log(drop_log.clone())
                .build()?,
        );
        // Inbound: silent Drop.
        rules.push(
            FilterRuleBuilder::default()
                .action(FilterRuleAction::Drop(DropAction::Drop))
                .direction(Direction::In)
                .quick(true)
                .log(drop_log)
                .build()?,
        );
        return Ok(rules);
    }

    // 4. When 4-Vector Leak Shield is active and a verified proxy TUN interface is up,
    //    allow outbound traffic routed through the TUN interface first.
    if shield.any() {
        if let Some(iface) = tun_iface.filter(|s| !s.trim().is_empty()) {
            rules.push(
                FilterRuleBuilder::default()
                    .action(FilterRuleAction::Pass)
                    .direction(Direction::Out)
                    .quick(true)
                    .interface(iface)
                    .build()?,
            );
        }
    }

    // 5. Vector 1: QUIC / HTTP3 (UDP 443) outbound drop.
    if shield.block_quic {
        rules.push(
            FilterRuleBuilder::default()
                .action(FilterRuleAction::Drop(DropAction::Drop))
                .direction(Direction::Out)
                .quick(true)
                .proto(Proto::Udp)
                .to(Endpoint::from(Port::from(443u16)))
                .log(drop_log.clone())
                .build()?,
        );
    }

    // 6. Vector 2: Direct cleartext DNS (UDP/TCP 53) & public DoH/DoT resolvers (443/853).
    if shield.block_dns_doh {
        for proto in [Proto::Udp, Proto::Tcp] {
            rules.push(
                FilterRuleBuilder::default()
                    .action(FilterRuleAction::Drop(DropAction::Drop))
                    .direction(Direction::Out)
                    .quick(true)
                    .proto(proto)
                    .to(Endpoint::from(Port::from(53u16)))
                    .log(drop_log.clone())
                    .build()?,
            );
        }
        for &ip in PUBLIC_DOH_IPV4 {
            for proto in [Proto::Tcp, Proto::Udp] {
                for port in [443u16, 853u16] {
                    rules.push(
                        FilterRuleBuilder::default()
                            .action(FilterRuleAction::Drop(DropAction::Drop))
                            .direction(Direction::Out)
                            .quick(true)
                            .af(AddrFamily::Ipv4)
                            .proto(proto)
                            .to(Endpoint::new(Ip::from(ip), Port::from(port)))
                            .log(drop_log.clone())
                            .build()?,
                    );
                }
            }
        }
        for &ip in PUBLIC_DOH_IPV6 {
            for proto in [Proto::Tcp, Proto::Udp] {
                for port in [443u16, 853u16] {
                    rules.push(
                        FilterRuleBuilder::default()
                            .action(FilterRuleAction::Drop(DropAction::Drop))
                            .direction(Direction::Out)
                            .quick(true)
                            .af(AddrFamily::Ipv6)
                            .proto(proto)
                            .to(Endpoint::new(Ip::from(ip), Port::from(port)))
                            .log(drop_log.clone())
                            .build()?,
                    );
                }
            }
        }
    }

    // 7. Vector 3: Direct global IPv6 (`2000::/3` and NAT64 `64:ff9b::/96`).
    if shield.block_ipv6 {
        let global_v6: pfctl::ipnetwork::IpNetwork = "2000::/3"
            .parse()
            .expect("valid static IPv6 CIDR 2000::/3");
        let nat64_v6: pfctl::ipnetwork::IpNetwork = "64:ff9b::/96"
            .parse()
            .expect("valid static IPv6 CIDR 64:ff9b::/96");
        for net in [global_v6, nat64_v6] {
            rules.push(
                FilterRuleBuilder::default()
                    .action(FilterRuleAction::Drop(DropAction::Drop))
                    .direction(Direction::Out)
                    .quick(true)
                    .af(AddrFamily::Ipv6)
                    .to(Endpoint::from(Ip::from(net)))
                    .log(drop_log.clone())
                    .build()?,
            );
        }
    }

    Ok(rules)
}

/// Idempotent teardown: flush rules -> remove anchor -> restore original PF enabled state.
fn teardown_pf_anchor(pf: &mut PfCtl, guard: &mut PfPolicyState) -> PlatformResult<()> {
    let _ = pf.flush_rules(PF_ANCHOR_NAME, RulesetKind::Filter);
    let _ = pf.try_remove_anchor(PF_ANCHOR_NAME, AnchorKind::Filter);

    if guard.pf_was_enabled == Some(false) {
        let _ = pf.try_disable();
    }

    guard.anchor_active = false;
    guard.pf_was_enabled = None;
    clear_persisted_pf_state();
    Ok(())
}

/// Selectively kill active PF connection states while preserving loopback (`127.0.0.0/8`, `::1`).
fn flush_non_loopback_states(pf: &mut PfCtl) -> usize {
    let Ok(states) = pf.get_states() else {
        return 0;
    };
    let mut killed = 0usize;
    for state in states {
        if should_kill_pf_state(&state) && pf.kill_state(&state).is_ok() {
            killed += 1;
        }
    }
    killed
}

fn should_kill_pf_state(state: &State) -> bool {
    let local_loopback = state
        .local_address()
        .map(|a| is_loopback_or_link_local(a.ip()))
        .unwrap_or(false);
    let remote_loopback = state
        .remote_address()
        .map(|a| is_loopback_or_link_local(a.ip()))
        .unwrap_or(false);
    !(local_loopback || remote_loopback)
}

fn is_loopback_or_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn detect_proxy_tun_ifname() -> Option<String> {
    let raw = crate::macos::access::detect_tun_adapter()?;
    // `detect_tun_adapter` returns e.g. `"utun12 (198.18.0.1)"` -> extract `"utun12"`.
    let ifname = raw.split_whitespace().next()?.trim();
    if ifname.starts_with("utun") && ifname.len() <= 15 {
        Some(ifname.to_string())
    } else {
        None
    }
}

fn pf_debug_logging_enabled() -> bool {
    std::env::var("CG_PF_DEBUG")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

fn open_pfctl() -> PlatformResult<PfCtl> {
    PfCtl::new().map_err(|e| map_pf_error("open /dev/pf", e))
}

fn map_pf_error(ctx: &str, err: pfctl::Error) -> PlatformError {
    if err.kind() == pfctl::ErrorKind::DeviceOpen {
        let is_root = unsafe { libc::geteuid() == 0 };
        if !is_root {
            return PlatformError::AccessDenied(format!(
                "{ctx} requires root privileges (install LaunchDaemon or run with sudo): {err}"
            ));
        }
    }
    PlatformError::Io(format!("pfctl {ctx} failed: {err}"))
}

fn pf_state_file_path() -> PathBuf {
    let base = if let Ok(dir) = std::env::var("CG_DATA_DIR") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            PathBuf::from(trimmed)
        } else {
            default_pf_state_dir()
        }
    } else {
        default_pf_state_dir()
    };
    base.join("pf_state.json")
}

fn default_pf_state_dir() -> PathBuf {
    if unsafe { libc::geteuid() == 0 } {
        PathBuf::from("/Library/Application Support/ClaudeGuard")
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("ClaudeGuard")
    } else {
        PathBuf::from("/tmp/ClaudeGuard")
    }
}

fn load_persisted_pf_state() -> Option<PersistedPfState> {
    let raw = std::fs::read_to_string(pf_state_file_path()).ok()?;
    serde_json::from_str(&raw).ok()
}

fn persist_pf_state(state: &PersistedPfState) {
    let path = pf_state_file_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(state) {
        let _ = std::fs::write(&path, json);
    }
}

fn clear_persisted_pf_state() {
    let _ = std::fs::remove_file(pf_state_file_path());
}

/// Helper used by `normalize_program_path` tests or callers wanting to verify rule presence.
#[allow(dead_code)]
pub(crate) fn _keep_imports_used(path: &str) -> String {
    normalize_program_path(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_loopback_and_dhcp_before_global_cut() {
        let rules = compile_pf_rules(true, ShieldVectorFlags::default(), None, false)
            .expect("global cut rules should compile");
        // lo0 pass + dhcp out + dhcp in + icmpv6 ndp + global drop out + global drop in = 6
        assert_eq!(rules.len(), 6);
    }

    #[test]
    fn compiles_all_three_shield_vectors_with_tun_bypass() {
        let flags = ShieldVectorFlags {
            block_quic: true,
            block_dns_doh: true,
            block_ipv6: true,
        };
        let rules = compile_pf_rules(false, flags, Some("utun12"), true)
            .expect("full shield rules with debug log should compile");
        // 4 base (lo0, dhcp*2, icmpv6) + 1 tun pass + active_rule_count()
        assert_eq!(rules.len(), 5 + flags.active_rule_count());
    }

    #[test]
    fn compiles_quic_only_without_tun() {
        let flags = ShieldVectorFlags {
            block_quic: true,
            block_dns_doh: false,
            block_ipv6: false,
        };
        let rules =
            compile_pf_rules(false, flags, None, false).expect("quic-only rules should compile");
        // 4 base + 1 quic rule
        assert_eq!(rules.len(), 5);
    }

    #[test]
    fn loopback_and_link_local_states_are_preserved() {
        assert!(is_loopback_or_link_local(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(is_loopback_or_link_local(IpAddr::V4(Ipv4Addr::new(
            169, 254, 1, 10
        ))));
        assert!(is_loopback_or_link_local(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(is_loopback_or_link_local(IpAddr::V6(
            "fe80::1".parse().unwrap()
        )));
        assert!(!is_loopback_or_link_local(IpAddr::V4(Ipv4Addr::new(
            1, 1, 1, 1
        ))));
        assert!(!is_loopback_or_link_local(IpAddr::V6(
            "2606:4700:4700::1111".parse().unwrap()
        )));
    }
}
