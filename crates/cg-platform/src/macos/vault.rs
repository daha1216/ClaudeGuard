//! Native macOS interactive user home resolution & Sovereign Vault helpers.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Returns the macOS Sovereign Vaults root under `home`:
/// `~/Library/Application Support/ClaudeGuard/Vaults`.
pub fn vaults_root_for_user_home(home: &Path) -> PathBuf {
    home.join("Library")
        .join("Application Support")
        .join("ClaudeGuard")
        .join("Vaults")
}

/// Resolves interactive macOS user home directories in priority order:
/// 1. `SUDO_USER` (`/Users/<user>`) when running under `sudo`
/// 2. Current `HOME` (when not `/var/root` or `/`)
/// 3. Active console user via `/dev/console` owner (`stat`) when running as root LaunchDaemon
/// 4. Existing non-shared directories under `/Users/*`
pub fn macos_user_home_dirs() -> Vec<PathBuf> {
    let mut homes = Vec::new();
    let mut seen = HashSet::new();

    let mut push_if_valid = |p: PathBuf| {
        if !p.is_dir() {
            return;
        }
        let s = p.to_string_lossy();
        if s == "/" || s == "/var/root" || s == "/private/var/root" {
            return;
        }
        if seen.insert(s.into_owned()) {
            homes.push(p);
        }
    };

    // 1. SUDO_USER takes top priority when elevated via sudo.
    if let Ok(sudo_user) = std::env::var("SUDO_USER") {
        let u = sudo_user.trim();
        if !u.is_empty() && u != "root" && !u.contains('/') {
            push_if_valid(PathBuf::from("/Users").join(u));
        }
    }

    // 2. Normal user HOME.
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        push_if_valid(PathBuf::from(home));
    }

    // 3. Console user (useful when running as root LaunchDaemon).
    if unsafe { libc::geteuid() == 0 } {
        if let Some(console_home) = console_user_home() {
            push_if_valid(console_home);
        }
    }

    // 4. Fallback scan of `/Users/*`.
    if let Ok(rd) = std::fs::read_dir("/Users") {
        let mut entries: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
                !name.is_empty()
                    && !name.starts_with('.')
                    && !name.eq_ignore_ascii_case("Shared")
                    && !name.eq_ignore_ascii_case("Guest")
                    && p.is_dir()
            })
            .collect();
        entries.sort();
        for p in entries {
            push_if_valid(p);
        }
    }

    homes
}

fn console_user_home() -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata("/dev/console").ok()?;
    let uid = meta.uid();
    if uid == 0 {
        return None;
    }
    let pw = unsafe { libc::getpwuid(uid) };
    if pw.is_null() {
        return None;
    }
    let dir_ptr = unsafe { (*pw).pw_dir };
    if dir_ptr.is_null() {
        return None;
    }
    let cstr = unsafe { std::ffi::CStr::from_ptr(dir_ptr) };
    let path = PathBuf::from(cstr.to_str().ok()?);
    path.is_dir().then_some(path)
}

/// Writes a POSIX/zsh-safe `vault-env.sh` helper inside `vault_root` for macOS terminals.
pub fn write_macos_vault_shell_script(
    vault_root: &Path,
    vault_id: &str,
    env_pairs: &[(String, String)],
) -> Result<PathBuf, String> {
    let script_path = vault_root.join("vault-env.sh");
    crate::vault_win::ensure_no_reparse_points_chain(&script_path)?;
    let mut out = String::new();
    out.push_str("#!/bin/zsh\n");
    out.push_str(&format!(
        "# ClaudeGuard Sovereign Vault environment ({vault_id})\n"
    ));
    out.push_str("# Usage: source ./vault-env.sh\n\n");
    for (k, v) in env_pairs {
        let escaped = v.replace('\'', "'\\''");
        out.push_str(&format!("export {k}='{escaped}'\n"));
    }
    std::fs::write(&script_path, out)
        .map_err(|e| format!("failed to write {}: {e}", script_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755));
    }
    crate::macos::path_guard::restore_macos_user_ownership_if_root(&script_path);
    Ok(script_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_macos_vault_root_and_live_user_home() {
        let home = PathBuf::from("/Users/alice");
        assert_eq!(
            vaults_root_for_user_home(&home),
            PathBuf::from("/Users/alice/Library/Application Support/ClaudeGuard/Vaults")
        );
        let homes = macos_user_home_dirs();
        assert!(
            !homes.is_empty(),
            "should discover at least one macOS user home"
        );
    }
}
