//! Native macOS `PlatformDriver` implementation.
//!
//! M1 wires elevation check, macOS secret protection, and honest capability reporting.
//! M2–M4 progressively fill in access/TUN, process/netwatch, `pfctl` firewall, vaults, and cleanroom.

use std::path::PathBuf;

use crate::access_win::{AccessEvidenceRaw, AccessInfo, AccessPath};
use crate::crypto_win::DpapiScope;
use crate::env_win::EnvInfo;
use crate::netwatch_win::TcpConn;
use crate::process_win::{LaunchTarget, ProcessIdentity, SweepMode, SweepReport};
use crate::traits::{
    FirewallEngine, PlatformCapabilities, PlatformDriver, PlatformError, PlatformResult,
    UnsupportedFirewallEngine,
};

/// Native macOS `PlatformDriver`.
#[derive(Debug, Default)]
pub struct MacosPlatformDriver {
    firewall: UnsupportedFirewallEngine,
}

impl MacosPlatformDriver {
    pub fn new() -> Self {
        Self::default()
    }
}

impl PlatformDriver for MacosPlatformDriver {
    fn capabilities(&self) -> PlatformCapabilities {
        PlatformCapabilities {
            os: "macos".to_string(),
            firewall_engine: self.firewall.engine_name().to_string(),
            app_quarantine: false,
            lockdown: false,
            global_cut: false,
            nic_disable: false,
            access_path_inspection: false,
            leak_watch: false,
            toast_notifications: false,
            dpapi_secrets: true,
            env_alignment: false,
            process_guard: false,
        }
    }

    fn firewall(&self) -> &dyn FirewallEngine {
        &self.firewall
    }

    fn is_elevated(&self) -> PlatformResult<bool> {
        Ok(unsafe { libc::geteuid() == 0 })
    }

    fn read_access_evidence(&self) -> PlatformResult<AccessEvidenceRaw> {
        Err(PlatformError::unsupported(
            "access_path_inspection",
            "macOS proxy/TUN inspection will be enabled in M2",
        ))
    }

    fn detect_tun_adapter(&self) -> PlatformResult<Option<String>> {
        Ok(None)
    }

    fn inspect_access_path(
        &self,
        _monitored_hosts: &[String],
    ) -> PlatformResult<(AccessPath, AccessInfo)> {
        Err(PlatformError::unsupported(
            "access_path_inspection",
            "macOS proxy/TUN inspection will be enabled in M2",
        ))
    }

    fn scan_tcp_connections(&self) -> PlatformResult<Vec<TcpConn>> {
        Ok(Vec::new())
    }

    fn discover_agent_exes(&self, _agent_id: &str) -> PlatformResult<Vec<PathBuf>> {
        Ok(Vec::new())
    }

    fn kill_gui_agent(&self, _agent_id: &str) -> PlatformResult<Vec<ProcessIdentity>> {
        Ok(Vec::new())
    }

    fn sweep_claude(&self, _mode: SweepMode) -> PlatformResult<SweepReport> {
        Ok(SweepReport::default())
    }

    fn launch_app_normal_privilege(&self, _target: &LaunchTarget) -> PlatformResult<()> {
        Err(PlatformError::unsupported(
            "process_guard",
            "macOS app launcher will be enabled in M2",
        ))
    }

    fn send_toast(&self, _title: &str, _body: &str) -> PlatformResult<()> {
        Ok(())
    }

    fn protect_secret(&self, plaintext: &[u8]) -> PlatformResult<Vec<u8>> {
        crate::macos::crypto::protect_bytes(plaintext, DpapiScope::LocalMachine)
    }

    fn unprotect_secret(&self, ciphertext: &[u8]) -> PlatformResult<Vec<u8>> {
        crate::macos::crypto::unprotect_bytes(ciphertext)
    }

    fn read_env_info(&self) -> PlatformResult<EnvInfo> {
        Ok(EnvInfo::default())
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
