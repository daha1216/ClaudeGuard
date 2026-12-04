//! Native macOS zsh shell gate wrapper installer for `claude` and `codex` CLIs.
//!
//! Respects macOS shell hygiene:
//! - Never defines POSIX aliases or overrides standard Unix tools.
//! - Writes a dedicated zsh function file at `~/.config/claudeguard/shell-gate.zsh`
//!   and adds a clearly delimited, idempotent `source` block to `~/.zshrc` only when
//!   explicitly enabled by the user.

use std::path::{Path, PathBuf};

/// Start marker injected into `~/.zshrc`.
pub const ZSHRC_START_MARKER: &str = "# >>> ClaudeGuard macOS CLI Gate >>>";
/// End marker injected into `~/.zshrc`.
pub const ZSHRC_END_MARKER: &str = "# <<< ClaudeGuard macOS CLI Gate <<<";

/// Returns `~/.zshrc` under `user_home`.
pub fn default_zshrc_path(user_home: &Path) -> PathBuf {
    user_home.join(".zshrc")
}

/// Returns `~/.config/claudeguard/shell-gate.zsh` under `user_home`.
pub fn shell_gate_script_path(user_home: &Path) -> PathBuf {
    user_home
        .join(".config")
        .join("claudeguard")
        .join("shell-gate.zsh")
}

fn sh_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

/// Renders the standalone zsh function script wrapping `claude` and `codex` with `<2ms` hook gate.
pub fn render_shell_gate_script(cli_exe: &Path) -> String {
    let exe_q = sh_single_quote(&cli_exe.to_string_lossy());
    format!(
        r#"# ClaudeGuard macOS CLI pre-flight gate (auto-generated, do not hand-edit)
# Uses zsh functions (never POSIX aliases) to gate `claude` and `codex`.

claude() {{
  if [[ -x {exe_q} ]]; then
    {exe_q} --hook-gate --agent claude-code --exit-code-block || return $?
  fi
  command claude "$@"
}}

codex() {{
  if [[ -x {exe_q} ]]; then
    {exe_q} --hook-gate --agent codex --exit-code-block || return $?
  fi
  command codex "$@"
}}
"#
    )
}

/// Renders the marked `~/.zshrc` snippet sourcing `~/.config/claudeguard/shell-gate.zsh`.
pub fn render_zshrc_block(gate_script: &Path) -> String {
    let script_q = sh_single_quote(&gate_script.to_string_lossy());
    format!("{ZSHRC_START_MARKER}\n[[ -r {script_q} ]] && source {script_q}\n{ZSHRC_END_MARKER}\n")
}

/// Strips any existing ClaudeGuard marked block from a `.zshrc` string.
pub fn strip_zshrc_block(existing: &str) -> String {
    let mut out = String::with_capacity(existing.len());
    let mut skipping = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed == ZSHRC_START_MARKER {
            skipping = true;
            continue;
        }
        if skipping {
            if trimmed == ZSHRC_END_MARKER {
                skipping = false;
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Returns updated `.zshrc` contents with the ClaudeGuard block installed or cleanly removed.
pub fn merge_zshrc_text(existing: &str, gate_script: &Path, install: bool) -> String {
    let cleaned = strip_zshrc_block(existing);
    if !install {
        return cleaned;
    }
    let mut out = cleaned;
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !out.is_empty() && !out.ends_with("\n\n") {
        out.push('\n');
    }
    out.push_str(&render_zshrc_block(gate_script));
    out
}

/// Checks whether `zshrc_path` currently contains the ClaudeGuard marked block.
pub fn is_zshrc_wrapped(zshrc_path: &Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(zshrc_path) else {
        return false;
    };
    raw.contains(ZSHRC_START_MARKER) && raw.contains(ZSHRC_END_MARKER)
}

/// Idempotently installs or removes the macOS zsh gate script and `~/.zshrc` source block.
pub fn sync_macos_zsh_profile(
    zshrc_path: &Path,
    cli_exe: &Path,
    install: bool,
) -> Result<(), String> {
    cg_platform::vault_win::ensure_no_reparse_points_chain(zshrc_path)?;
    let user_home = zshrc_path
        .parent()
        .ok_or_else(|| format!("invalid zshrc path: {}", zshrc_path.display()))?;
    cg_platform::vault_win::safe_create_dir_all_no_reparse(user_home)?;
    let gate_script = shell_gate_script_path(user_home);
    cg_platform::vault_win::ensure_no_reparse_points_chain(&gate_script)?;

    if install {
        if let Some(parent) = gate_script.parent() {
            cg_platform::vault_win::safe_create_dir_all_no_reparse(parent)?;
        }
        std::fs::write(&gate_script, render_shell_gate_script(cli_exe))
            .map_err(|e| format!("failed to write {}: {e}", gate_script.display()))?;
        cg_platform::macos::path_guard::restore_macos_user_ownership_if_root(&gate_script);
    } else if gate_script.is_file() {
        let _ = std::fs::remove_file(&gate_script);
    }

    let existing = if zshrc_path.is_file() {
        let raw = std::fs::read_to_string(zshrc_path)
            .map_err(|e| format!("failed to read {}: {e}", zshrc_path.display()))?;
        let already_wrapped = raw.contains(ZSHRC_START_MARKER) && raw.contains(ZSHRC_END_MARKER);
        let bak_path = PathBuf::from(format!("{}.cg-bak", zshrc_path.display()));
        if (!bak_path.exists() || !already_wrapped)
            && cg_platform::vault_win::ensure_no_reparse_points_chain(&bak_path).is_ok()
        {
            if std::fs::write(&bak_path, raw.as_bytes()).is_ok() {
                cg_platform::macos::path_guard::restore_macos_user_ownership_if_root(&bak_path);
            }
        }
        raw
    } else if !install {
        return Ok(());
    } else {
        String::new()
    };

    let updated = merge_zshrc_text(&existing, &gate_script, install);
    if updated == existing && zshrc_path.is_file() {
        return Ok(());
    }
    std::fs::write(zshrc_path, updated)
        .map_err(|e| format!("failed to write {}: {e}", zshrc_path.display()))?;
    cg_platform::macos::path_guard::restore_macos_user_ownership_if_root(zshrc_path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zshrc_merge_and_strip_are_idempotent_and_alias_free() {
        let cli = Path::new("/Applications/ClaudeGuard.app/Contents/MacOS/claudeguard-cli");
        let script = render_shell_gate_script(cli);
        assert!(script.contains("claude()"));
        assert!(script.contains("codex()"));
        assert!(!script.contains("alias "));

        let gate_path = Path::new("/Users/alice/.config/claudeguard/shell-gate.zsh");
        let original = "export PATH=\"$HOME/.local/bin:$PATH\"\n";
        let once = merge_zshrc_text(original, gate_path, true);
        let twice = merge_zshrc_text(&once, gate_path, true);
        assert_eq!(once, twice);
        assert!(once.contains(ZSHRC_START_MARKER));
        assert!(once.contains(ZSHRC_END_MARKER));

        let removed = merge_zshrc_text(&once, gate_path, false);
        assert!(!removed.contains(ZSHRC_START_MARKER));
        assert!(removed.contains("export PATH="));
    }
}
