//! Native macOS `PlatformDriver` implementation.
//!
//! M1: elevation check, ring AES-256-GCM + `CGMAC001` secret protection.
//! M2: `scutil --proxy` + `getifaddrs`/`netstat` TUN inspection, `sysinfo`/`libproc` process guard,
//!     `lsof` TCP leak scanner, and `/etc/localtime` + `AppleLocale` env reader.
//! M3–M4: `pfctl-rs` firewall, LaunchDaemon, vaults, cleanroom, and CLI hooks.

use std::path::PathBuf;

use crate::access_win::{AccessEvidenceRaw, AccessInfo, AccessPath};
use crate::crypto_win::DpapiScope;
use crate::env_win::EnvInfo;
use crate::netwatch_win::TcpConn;
use crate::process_win::{LaunchTarget, ProcessIdentity, SweepMode, SweepReport};
use crate::macos::firewall_pf::shared_pf_engine;
use crate::traits::{
    FirewallEngine, PlatformCapabilities, PlatformDriver, PlatformError, PlatformResult,
};

/// Native macOS `PlatformDriver`.
#[derive(Debug, Default)]
pub struct MacosPlatformDriver;

impl MacosPlatformDriver {
    pub fn new() -> Self {
        Self
    }
}

impl PlatformDriver for MacosPlatformDriver {
    fn capabilities(&self) -> PlatformCapabilities {
        PlatformCapabilities {
            os: "macos".to_string(),
            firewall_engine: self.firewall().engine_name().to_string(),
            app_quarantine: false,
            lockdown: true,
            global_cut: true,
            nic_disable: false,
            access_path_inspection: true,
            leak_watch: true,
            toast_notifications: true,
            dpapi_secrets: true,
            env_alignment: true,
            process_guard: true,
        }
    }

    fn firewall(&self) -> &dyn FirewallEngine {
        shared_pf_engine()
    }

    fn is_elevated(&self) -> PlatformResult<bool> {
        Ok(unsafe { libc::geteuid() == 0 })
    }

    fn read_access_evidence(&self) -> PlatformResult<AccessEvidenceRaw> {
        Ok(crate::macos::access::read_proxy_evidence())
    }

    fn detect_tun_adapter(&self) -> PlatformResult<Option<String>> {
        Ok(crate::macos::access::detect_tun_adapter())
    }

    fn inspect_access_path(
        &self,
        monitored_hosts: &[String],
    ) -> PlatformResult<(AccessPath, AccessInfo)> {
        Ok(crate::macos::access::inspect_access_path(monitored_hosts))
    }

    fn scan_tcp_connections(&self) -> PlatformResult<Vec<TcpConn>> {
        Ok(crate::macos::netwatch::established_conns())
    }

    fn discover_agent_exes(&self, agent_id: &str) -> PlatformResult<Vec<PathBuf>> {
        Ok(crate::macos::process::discover_agent_exes(agent_id))
    }

    fn discover_cli_exes(&self, cli_id: &str) -> PlatformResult<Vec<PathBuf>> {
        Ok(crate::macos::process::discover_cli_exes(cli_id))
    }

    fn kill_gui_agent(&self, agent_id: &str) -> PlatformResult<Vec<ProcessIdentity>> {
        Ok(crate::macos::process::kill_gui_agent(agent_id))
    }

    fn kill_cli_agent(&self, cli_id: &str) -> PlatformResult<Vec<ProcessIdentity>> {
        Ok(crate::macos::process::kill_cli_agent(cli_id))
    }

    fn sweep_claude(&self, mode: SweepMode) -> PlatformResult<SweepReport> {
        Ok(crate::macos::process::sweep_claude(mode))
    }

    fn sweep_all_orphans(&self) -> PlatformResult<SweepReport> {
        Ok(crate::macos::process::sweep_claude(SweepMode::Residual))
    }

    fn launch_app_normal_privilege(&self, target: &LaunchTarget) -> PlatformResult<()> {
        crate::macos::process::launch_normal_privilege(target)
    }

    fn send_toast(&self, title: &str, body: &str) -> PlatformResult<()> {
        crate::macos::notify::send_notification(title, body)
    }

    fn protect_secret(&self, plaintext: &[u8]) -> PlatformResult<Vec<u8>> {
        crate::macos::crypto::protect_bytes(plaintext, DpapiScope::LocalMachine)
    }

    fn unprotect_secret(&self, ciphertext: &[u8]) -> PlatformResult<Vec<u8>> {
        crate::macos::crypto::unprotect_bytes(ciphertext)
    }

    fn read_env_info(&self) -> PlatformResult<EnvInfo> {
        Ok(crate::macos::env::read_env_info())
    }

    fn read_default_location(&self) -> PlatformResult<(Option<String>, Option<String>)> {
        Ok((None, None))
    }

    fn write_default_location(&self, _lat: &str, _lon: &str) -> PlatformResult<()> {
        Err(PlatformError::unsupported(
            "env_alignment",
            "default location override is not supported on macOS",
        ))
    }

    fn delete_default_location(&self) -> PlatformResult<()> {
        Err(PlatformError::unsupported(
            "env_alignment",
            "default location override is not supported on macOS",
        ))
    }
}
