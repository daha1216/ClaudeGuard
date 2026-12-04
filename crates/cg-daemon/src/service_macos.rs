//! Native macOS `launchd` system daemon host & installer (`/Library/LaunchDaemons/com.claudeguard.daemon.plist`).
//!
//! Mirrors `service_win.rs` CLI modes (`--install-service`, `--uninstall-service`, `--service-status`,
//! and default service mode) using Apple's `launchctl bootstrap` / `bootout` / `print` APIs and
//! POSIX `SIGTERM`/`SIGINT` graceful shutdown handling.

use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use crate::service_win::{
    DaemonConfig, DaemonRuntime, PlatformFactory, ServiceInstallStatus, ServiceState, StopBehavior,
};

/// macOS `launchd` service label.
pub const LAUNCHD_LABEL: &str = "com.claudeguard.daemon";

/// System-wide LaunchDaemon property list path (runs as root so `/dev/pf` ioctl works).
pub const LAUNCHD_PLIST_PATH: &str = "/Library/LaunchDaemons/com.claudeguard.daemon.plist";

/// Default LaunchDaemon log path.
pub const LAUNCHD_LOG_PATH: &str = "/var/log/claudeguard-daemon.log";

static STOP_SIGNAL_RECEIVED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_termination_signal(_sig: libc::c_int) {
    STOP_SIGNAL_RECEIVED.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    STOP_SIGNAL_RECEIVED.store(false, Ordering::SeqCst);
    unsafe {
        libc::signal(
            libc::SIGTERM,
            handle_termination_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            handle_termination_signal as *const () as libc::sighandler_t,
        );
    }
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Renders the `/Library/LaunchDaemons/com.claudeguard.daemon.plist` XML for `exe_path`.
pub fn render_launchd_plist(exe_path: &Path) -> Result<String, String> {
    let raw = exe_path
        .to_str()
        .ok_or_else(|| format!("executable path is not valid UTF-8: {}", exe_path.display()))?;
    if raw.trim().is_empty() || raw.contains(['\0', '\r', '\n']) {
        return Err(format!("invalid service executable path: {raw}"));
    }
    let escaped_exe = xml_escape(raw);
    let escaped_log = xml_escape(LAUNCHD_LOG_PATH);
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LAUNCHD_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{escaped_exe}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>ProcessType</key>
    <string>Interactive</string>
    <key>ExitTimeOut</key>
    <integer>20</integer>
    <key>StandardOutPath</key>
    <string>{escaped_log}</string>
    <key>StandardErrorPath</key>
    <string>{escaped_log}</string>
</dict>
</plist>
"#
    ))
}

fn require_root(action: &str) -> Result<(), String> {
    if unsafe { libc::geteuid() != 0 } {
        return Err(format!(
            "{action} requires root privileges (run with sudo)"
        ));
    }
    Ok(())
}

/// Runs `claudeguard-daemon` as a macOS `launchd` service until `SIGTERM` or `SIGINT`.
pub fn run_as_macos_service(
    config: DaemonConfig,
    factory: PlatformFactory,
) -> Result<(), String> {
    install_signal_handlers();

    let (driver, probe_runner, recovery_executor) = factory();
    let runtime = DaemonRuntime::start(config.clone(), driver, probe_runner, recovery_executor)?;
    eprintln!(
        "claudeguard-daemon launchd service started (socket={}; data_dir={}; heal={:?})",
        runtime.pipe_name(),
        config.data_dir.display(),
        runtime.heal_report().status,
    );

    let (stop_tx, stop_rx) = mpsc::channel::<StopBehavior>();
    let shutdown_behavior = config.shutdown_policy.on_stop;
    std::thread::Builder::new()
        .name("cg-signal-waiter".to_string())
        .spawn(move || {
            while !STOP_SIGNAL_RECEIVED.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(100));
            }
            let _ = stop_tx.send(shutdown_behavior);
        })
        .map_err(|e| format!("failed to spawn signal waiter thread: {e}"))?;

    let behavior = stop_rx.recv().unwrap_or(config.shutdown_policy.on_stop);
    runtime.shutdown_graceful(behavior)
}

/// Installs (or updates) `/Library/LaunchDaemons/com.claudeguard.daemon.plist`.
pub fn install_service(
    exe_path: &Path,
    start_now: bool,
) -> Result<ServiceInstallStatus, String> {
    require_root("install_service")?;
    let abs_exe = std::fs::canonicalize(exe_path)
        .map_err(|e| format!("failed to canonicalize {}: {e}", exe_path.display()))?;
    let plist_xml = render_launchd_plist(&abs_exe)?;
    let plist_path = Path::new(LAUNCHD_PLIST_PATH);
    let created_new = !plist_path.exists();

    std::fs::write(plist_path, plist_xml)
        .map_err(|e| format!("failed to write {LAUNCHD_PLIST_PATH}: {e}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(plist_path, std::fs::Permissions::from_mode(0o644));
    }

    let mut started = false;
    if start_now {
        // Bootout any existing instance first (ignore errors when not previously loaded).
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &format!("system/{LAUNCHD_LABEL}")])
            .output();

        let bootstrap = Command::new("/bin/launchctl")
            .args(["bootstrap", "system", LAUNCHD_PLIST_PATH])
            .output()
            .map_err(|e| format!("failed to invoke launchctl bootstrap: {e}"))?;
        if !bootstrap.status.success() {
            let stderr = String::from_utf8_lossy(&bootstrap.stderr);
            return Err(format!("launchctl bootstrap failed: {}", stderr.trim()));
        }

        let _ = Command::new("/bin/launchctl")
            .args(["kickstart", "-k", &format!("system/{LAUNCHD_LABEL}")])
            .output();
        started = true;
    }

    Ok(ServiceInstallStatus {
        service_name: LAUNCHD_LABEL.to_string(),
        binary_path: abs_exe.to_string_lossy().into_owned(),
        created_new,
        started,
    })
}

/// Stops (if loaded) and removes `/Library/LaunchDaemons/com.claudeguard.daemon.plist`.
pub fn uninstall_service() -> Result<bool, String> {
    require_root("uninstall_service")?;
    let plist_path = Path::new(LAUNCHD_PLIST_PATH);
    let existed = plist_path.exists();

    let _ = Command::new("/bin/launchctl")
        .args(["bootout", &format!("system/{LAUNCHD_LABEL}")])
        .output();

    if existed {
        std::fs::remove_file(plist_path)
            .map_err(|e| format!("failed to remove {LAUNCHD_PLIST_PATH}: {e}"))?;
    }
    Ok(existed)
}

/// Queries live `launchd` state for `com.claudeguard.daemon` without requiring root.
pub fn query_service_status() -> Result<ServiceState, String> {
    let plist_exists = Path::new(LAUNCHD_PLIST_PATH).exists();
    let output = Command::new("/bin/launchctl")
        .args(["print", &format!("system/{LAUNCHD_LABEL}")])
        .output()
        .map_err(|e| format!("failed to invoke launchctl print: {e}"))?;

    if !output.status.success() {
        return Ok(if plist_exists {
            ServiceState::Stopped
        } else {
            ServiceState::NotInstalled
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_launchctl_print_state(&stdout, plist_exists))
}

/// Pure parser for `launchctl print system/com.claudeguard.daemon` output.
pub fn parse_launchctl_print_state(stdout: &str, plist_exists: bool) -> ServiceState {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("state =") {
            let val = rest.trim().to_ascii_lowercase();
            return match val.as_str() {
                "running" => ServiceState::Running,
                "waiting" | "not running" | "spawn scheduled" => ServiceState::Stopped,
                _ => ServiceState::Unknown,
            };
        }
    }
    if stdout.contains("pid = ") {
        ServiceState::Running
    } else if plist_exists {
        ServiceState::Stopped
    } else {
        ServiceState::NotInstalled
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_launchd_plist_with_xml_escaping() {
        let xml = render_launchd_plist(Path::new(
            "/Applications/ClaudeGuard.app/Contents/MacOS/claudeguard-daemon",
        ))
        .expect("plist should render");
        assert!(xml.contains("<string>com.claudeguard.daemon</string>"));
        assert!(xml.contains("/Applications/ClaudeGuard.app/Contents/MacOS/claudeguard-daemon"));
        assert!(xml.contains("<key>RunAtLoad</key>"));
        assert!(xml.contains("<key>ExitTimeOut</key>"));
        assert!(xml.contains("<integer>20</integer>"));
    }

    #[test]
    fn parses_launchctl_print_states_accurately() {
        let running = "system/com.claudeguard.daemon = {\n\tactive count = 1\n\tstate = running\n\tpid = 4210\n}\n";
        assert_eq!(
            parse_launchctl_print_state(running, true),
            ServiceState::Running
        );

        let stopped = "system/com.claudeguard.daemon = {\n\tstate = not running\n}\n";
        assert_eq!(
            parse_launchctl_print_state(stopped, true),
            ServiceState::Stopped
        );

        assert_eq!(
            parse_launchctl_print_state("", false),
            ServiceState::NotInstalled
        );
    }
}
