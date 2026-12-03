//! Native macOS AI client discovery, process monitoring, PID-reuse-safe termination, and Safe Launch.
//!
//! Uses `sysinfo 0.30` (backed by native macOS `libproc` + `sysctl(KERN_PROCARGS2)`) so process
//! scanning requires zero shell-outs and verifies `(pid, start_time, exe_path)` immediately before
//! signaling.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use sysinfo::{Pid, ProcessRefreshKind, System, UpdateKind};

use crate::process_win::{
    same_identity, CachedProcessSnapshot, LaunchTarget, ProcessIdentity, SweepMode, SweepReport,
};
use crate::traits::{PlatformError, PlatformResult};

fn user_home_dir() -> Option<PathBuf> {
    std::env::var("HOME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn app_search_roots() -> Vec<PathBuf> {
    let mut roots = vec![PathBuf::from("/Applications")];
    if let Some(home) = user_home_dir() {
        roots.push(home.join("Applications"));
    }
    roots
}

/// Discovers installed macOS `.app` bundle executables for a guarded GUI agent
/// (`claude`, `chatgpt`, `antigravity`).
pub fn discover_agent_exes(agent_id: &str) -> Vec<PathBuf> {
    let candidates: &[(&str, &str)] = match agent_id.trim().to_ascii_lowercase().as_str() {
        "claude" => &[("Claude.app", "Contents/MacOS/Claude")],
        "chatgpt" => &[
            ("ChatGPT.app", "Contents/MacOS/ChatGPT"),
            ("Codex.app", "Contents/MacOS/Codex"),
        ],
        "antigravity" => &[
            ("Antigravity.app", "Contents/MacOS/Antigravity"),
            ("Antigravity.app", "Contents/MacOS/Electron"),
        ],
        _ => return Vec::new(),
    };

    let mut found = Vec::new();
    for root in app_search_roots() {
        for (bundle, rel_bin) in candidates {
            let exe = root.join(bundle).join(rel_bin);
            if exe.is_file() && !found.contains(&exe) {
                found.push(exe);
            }
        }
    }
    found
}

/// Discovers installed macOS CLI binaries for `claude-code` (`claude`) or `codex` (`codex`).
pub fn discover_cli_exes(cli_id: &str) -> Vec<PathBuf> {
    let bin_name = match cli_id.trim().to_ascii_lowercase().as_str() {
        "claude-code" | "claude" => "claude",
        "codex" | "codex-cli" => "codex",
        _ => return Vec::new(),
    };

    let mut search_dirs: Vec<PathBuf> = vec![
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
    ];
    if let Some(home) = user_home_dir() {
        search_dirs.push(home.join(".local/bin"));
        search_dirs.push(home.join(".npm-global/bin"));
        search_dirs.push(home.join(".volta/bin"));
        search_dirs.push(home.join(".cargo/bin"));
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            if !dir.as_os_str().is_empty() && !search_dirs.contains(&dir) {
                search_dirs.push(dir);
            }
        }
    }

    let mut found = Vec::new();
    for dir in search_dirs {
        let candidate = dir.join(bin_name);
        if candidate.is_file() && !found.contains(&candidate) {
            found.push(candidate);
        }
    }
    found
}

/// Returns `true` if a running macOS process belongs to the given guarded GUI agent.
pub fn matches_gui_agent(agent_id: &str, exe_path: &str, name: &str) -> bool {
    let path_l = exe_path.to_ascii_lowercase();
    let name_l = name.to_ascii_lowercase();
    match agent_id.trim().to_ascii_lowercase().as_str() {
        "claude" => {
            path_l.contains("/claude.app/")
                || (name_l == "claude" && path_l.contains("/applications/"))
        }
        "chatgpt" => {
            path_l.contains("/chatgpt.app/")
                || path_l.contains("/codex.app/")
                || name_l == "chatgpt"
        }
        "antigravity" => {
            path_l.contains("/antigravity.app/")
                || name_l == "antigravity"
                || name_l.starts_with("antigravity helper")
        }
        _ => false,
    }
}

/// Returns `true` if a running macOS process belongs to the given CLI agent (`claude-code`, `codex`).
pub fn matches_cli_agent(cli_id: &str, exe_path: &str, name: &str, cmdline: &str) -> bool {
    let path_l = exe_path.to_ascii_lowercase();
    let name_l = name.to_ascii_lowercase();
    let cmd_l = cmdline.to_ascii_lowercase();
    if path_l.contains(".app/contents/") {
        return false;
    }
    match cli_id.trim().to_ascii_lowercase().as_str() {
        "claude-code" => {
            name_l == "claude"
                || path_l.ends_with("/claude")
                || (name_l == "node" && cmd_l.contains("@anthropic-ai/claude-code"))
        }
        "codex" => {
            name_l == "codex"
                || path_l.ends_with("/codex")
                || (name_l == "node" && cmd_l.contains("@openai/codex"))
        }
        _ => false,
    }
}

fn snapshot_system_processes() -> System {
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessRefreshKind::new()
            .with_exe(UpdateKind::OnlyIfNotSet)
            .with_cmd(UpdateKind::OnlyIfNotSet),
    );
    sys
}

fn kill_verified_identities(targets: Vec<(ProcessIdentity, Option<u32>)>) -> Vec<ProcessIdentity> {
    if targets.is_empty() {
        return Vec::new();
    }
    let target_pids: HashSet<u32> = targets.iter().map(|(id, _)| id.pid).collect();
    let mut ordered = targets;
    ordered.sort_by_key(|(_, ppid)| {
        if ppid.is_some_and(|p| target_pids.contains(&p)) {
            0u8
        } else {
            1u8
        }
    });

    let my_pid = std::process::id();
    let mut killed = Vec::new();

    for (expected, _) in ordered {
        if expected.pid <= 1 || expected.pid == my_pid {
            continue;
        }
        let mut check_sys = System::new();
        let pid = Pid::from_u32(expected.pid);
        check_sys.refresh_process_specifics(
            pid,
            ProcessRefreshKind::new().with_exe(UpdateKind::OnlyIfNotSet),
        );
        let Some(proc_now) = check_sys.process(pid) else {
            continue;
        };
        let observed = ProcessIdentity {
            pid: expected.pid,
            start_time: proc_now.start_time(),
            exe_path: proc_now
                .exe()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
        };
        if !same_identity(&expected, &observed) {
            continue;
        }

        let rc = unsafe { libc::kill(expected.pid as libc::pid_t, libc::SIGTERM) };
        if rc == 0 {
            std::thread::sleep(Duration::from_millis(120));
            let alive = unsafe { libc::kill(expected.pid as libc::pid_t, 0) } == 0;
            if alive {
                let _ = unsafe { libc::kill(expected.pid as libc::pid_t, libc::SIGKILL) };
            }
            killed.push(expected);
        }
    }
    killed
}

/// Kills running macOS GUI agent processes with PID-reuse re-verification.
pub fn kill_gui_agent(agent_id: &str) -> Vec<ProcessIdentity> {
    let sys = snapshot_system_processes();
    let mut targets = Vec::new();
    for (pid, proc_info) in sys.processes() {
        let exe_path = proc_info
            .exe()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let name = proc_info.name();
        if matches_gui_agent(agent_id, &exe_path, name) {
            targets.push((
                ProcessIdentity {
                    pid: pid.as_u32(),
                    start_time: proc_info.start_time(),
                    exe_path,
                },
                proc_info.parent().map(|p| p.as_u32()),
            ));
        }
    }
    kill_verified_identities(targets)
}

/// Kills running macOS CLI agent processes (never touches ancestor terminals).
pub fn kill_cli_agent(cli_id: &str) -> Vec<ProcessIdentity> {
    let sys = snapshot_system_processes();
    let mut targets = Vec::new();
    for (pid, proc_info) in sys.processes() {
        let exe_path = proc_info
            .exe()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let name = proc_info.name();
        let cmdline = proc_info.cmd().join(" ");
        if matches_cli_agent(cli_id, &exe_path, name, &cmdline) {
            targets.push((
                ProcessIdentity {
                    pid: pid.as_u32(),
                    start_time: proc_info.start_time(),
                    exe_path,
                },
                proc_info.parent().map(|p| p.as_u32()),
            ));
        }
    }
    kill_verified_identities(targets)
}

/// Sweeps orphaned macOS agent helper processes whose parent PID is 1 (`launchd`) or dead.
pub fn sweep_claude(mode: SweepMode) -> SweepReport {
    let sys = snapshot_system_processes();
    let live_pids: HashMap<u32, String> = sys
        .processes()
        .iter()
        .map(|(pid, p)| (pid.as_u32(), p.name().to_string()))
        .collect();

    let mut scanned = 0usize;
    let mut targets = Vec::new();
    for (pid, proc_info) in sys.processes() {
        let exe_path = proc_info
            .exe()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let name = proc_info.name();
        if !matches_gui_agent("claude", &exe_path, name) {
            continue;
        }
        scanned += 1;
        let ppid = proc_info.parent().map(|p| p.as_u32());
        let is_orphan_helper = name.to_ascii_lowercase().contains("helper")
            && ppid.is_none_or(|p| p <= 1 || !live_pids.contains_key(&p));
        let should_kill = match mode {
            SweepMode::Manual => true,
            SweepMode::Residual => is_orphan_helper,
        };
        if should_kill {
            targets.push((
                ProcessIdentity {
                    pid: pid.as_u32(),
                    start_time: proc_info.start_time(),
                    exe_path,
                },
                ppid,
            ));
        }
    }
    let killed = kill_verified_identities(targets);
    let count = killed.len();
    SweepReport {
        scanned,
        killed: count,
        desktop_killed: count,
        cli_killed: 0,
        unconfirmed: 0,
        detail: killed
            .iter()
            .map(|id| format!("pid={} ({})", id.pid, id.exe_path))
            .collect(),
        note: if count == 0 {
            "未发现残留进程".into()
        } else {
            format!("已清理 {count} 个残留进程")
        },
    }
}

/// Populates `gui_counts`, `cli_counts`, and `orphan_counts` on a `CachedProcessSnapshot`
/// using native macOS `.app` bundle and CLI matching rules.
pub fn enrich_process_snapshot_macos(snap: &mut CachedProcessSnapshot) {
    let live_pids: HashSet<u32> = snap.procs.iter().map(|p| p.pid).collect();
    let mut gui_counts: HashMap<String, usize> = HashMap::new();
    let mut cli_counts: HashMap<String, usize> = HashMap::new();
    let mut orphan_counts: HashMap<String, usize> = HashMap::new();

    for proc_info in &snap.procs {
        let exe = proc_info.path_l.as_str();
        let name = proc_info.name_l.as_str();
        let cmd = proc_info.cmd_l.as_str();
        let is_orphan_helper = name.contains("helper")
            && (proc_info.ppid <= 1 || !live_pids.contains(&proc_info.ppid));

        for agent_id in ["claude", "chatgpt", "antigravity"] {
            if matches_gui_agent(agent_id, exe, name) {
                if is_orphan_helper {
                    *orphan_counts.entry(agent_id.to_string()).or_insert(0) += 1;
                } else if !name.contains("helper") {
                    *gui_counts.entry(agent_id.to_string()).or_insert(0) += 1;
                }
            }
        }
        for cli_id in ["claude-code", "codex"] {
            if matches_cli_agent(cli_id, exe, name, cmd) {
                *cli_counts.entry(cli_id.to_string()).or_insert(0) += 1;
            }
        }
    }

    snap.gui_counts = gui_counts;
    snap.cli_counts = cli_counts;
    snap.orphan_counts = orphan_counts;
}

/// Launches a macOS application or CLI binary cleanly (stripping `ELECTRON_RUN_AS_NODE`).
pub fn launch_normal_privilege(target: &LaunchTarget) -> PlatformResult<()> {
    match target {
        LaunchTarget::AppsFolder { app_user_model_id } => Err(PlatformError::Unsupported {
            feature: "msix_apps_folder".into(),
            detail: format!("Windows AppsFolder launch ({app_user_model_id}) is not used on macOS"),
        }),
        LaunchTarget::Executable {
            path,
            args,
            extra_env,
            working_dir,
        } => {
            if !path.exists() {
                return Err(PlatformError::InvalidInput(format!(
                    "target executable does not exist: {}",
                    path.display()
                )));
            }
            let mut cmd = if path.extension().and_then(|e| e.to_str()) == Some("app") {
                let mut c = Command::new("/usr/bin/open");
                c.arg("-n").arg("-a").arg(path);
                if !args.is_empty() {
                    c.arg("--args").args(args);
                }
                c
            } else {
                let mut c = Command::new(path);
                c.args(args);
                c
            };
            cmd.env_remove("ELECTRON_RUN_AS_NODE");
            for (k, v) in extra_env {
                cmd.env(k, v);
            }
            if let Some(dir) = working_dir {
                if dir.is_dir() {
                    cmd.current_dir(dir);
                }
            }
            cmd.spawn().map(|_| ()).map_err(|e| {
                PlatformError::Io(format!("failed to launch {}: {e}", path.display()))
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_macos_app_bundles_and_clis_accurately() {
        assert!(matches_gui_agent(
            "claude",
            "/Applications/Claude.app/Contents/MacOS/Claude",
            "Claude"
        ));
        assert!(matches_gui_agent(
            "antigravity",
            "/Applications/Antigravity.app/Contents/Frameworks/Antigravity Helper.app/Contents/MacOS/Antigravity Helper",
            "Antigravity Helper"
        ));
        assert!(!matches_cli_agent(
            "claude-code",
            "/Applications/Claude.app/Contents/MacOS/Claude",
            "Claude",
            "/Applications/Claude.app/Contents/MacOS/Claude"
        ));
        assert!(matches_cli_agent(
            "claude-code",
            "/Users/alice/.local/bin/claude",
            "claude",
            "claude --model sonnet"
        ));
        assert!(matches_cli_agent(
            "codex",
            "/opt/homebrew/bin/node",
            "node",
            "node /opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js"
        ));
    }
}
