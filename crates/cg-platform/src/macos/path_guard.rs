//! macOS path safety helpers.
//!
//! On macOS, `/var`, `/tmp`, and `/etc` are immutable Apple OS root symlinks pointing to
//! `private/var`, `private/tmp`, and `private/etc`. Any ancestor walk that rejects all symlinks
//! must explicitly recognize these three OS aliases while still blocking all user-controlled
//! symlinks and `..` traversal.

use std::path::{Path, PathBuf};

/// Returns `true` iff `path` is one of Apple's standard root-level OS symlinks
/// (`/var -> private/var`, `/tmp -> private/tmp`, `/etc -> private/etc`).
pub fn is_macos_system_root_symlink(path: &Path) -> bool {
    let expected_suffix = match path.to_str() {
        Some("/var") => "private/var",
        Some("/tmp") => "private/tmp",
        Some("/etc") => "private/etc",
        _ => return false,
    };
    match std::fs::read_link(path) {
        Ok(target) => {
            let s = target.to_string_lossy();
            s == expected_suffix || s == format!("/{expected_suffix}")
        }
        Err(_) => false,
    }
}

/// Normalizes leading macOS OS root aliases (`/var/...`, `/tmp/...`, `/etc/...`) to their
/// canonical `/private/...` prefix so downstream `O_NOFOLLOW` operations see real directories.
pub fn normalize_macos_system_root_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    for (alias, real) in [
        ("/var/", "/private/var/"),
        ("/tmp/", "/private/tmp/"),
        ("/etc/", "/private/etc/"),
    ] {
        if let Some(rest) = s.strip_prefix(alias) {
            return PathBuf::from(format!("{real}{rest}"));
        }
    }
    match s.as_ref() {
        "/var" => PathBuf::from("/private/var"),
        "/tmp" => PathBuf::from("/private/tmp"),
        "/etc" => PathBuf::from("/private/etc"),
        _ => path.to_path_buf(),
    }
}

/// Extracts `/Users/<username>` when `path` resides inside a standard interactive macOS user home.
pub fn extract_macos_user_home_root(path: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let mut comps = path.components();
    if comps.next() != Some(Component::RootDir) {
        return None;
    }
    let users = comps.next()?;
    if users.as_os_str() != "Users" {
        return None;
    }
    let Component::Normal(user_os) = comps.next()? else {
        return None;
    };
    let user = user_os.to_str()?;
    if user.is_empty()
        || user.starts_with('.')
        || user.eq_ignore_ascii_case("Shared")
        || user.eq_ignore_ascii_case("Guest")
        || user.eq_ignore_ascii_case("root")
    {
        return None;
    }
    Some(PathBuf::from("/Users").join(user))
}

/// When running as the `root` LaunchDaemon (`geteuid() == 0`), restores ownership of newly created
/// directories/files inside `/Users/<username>/...` back to `<username>`'s `(uid, gid)` via
/// `lchown` (never following symlinks), preventing `root:wheel` lockout on `~/.zshrc`,
/// `~/.claude/settings.json`, or Sovereign Vault directories.
pub fn restore_macos_user_ownership_if_root(path: &Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let Some(home_root) = extract_macos_user_home_root(path) else {
        return;
    };
    let Ok(meta) = std::fs::symlink_metadata(&home_root) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let uid = meta.uid();
    let gid = meta.gid();
    if uid < 500 {
        return;
    }
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    unsafe {
        let _ = libc::lchown(c_path.as_ptr(), uid, gid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_apple_os_root_symlinks_only() {
        assert!(is_macos_system_root_symlink(Path::new("/var")));
        assert!(is_macos_system_root_symlink(Path::new("/tmp")));
        assert!(is_macos_system_root_symlink(Path::new("/etc")));
        assert!(!is_macos_system_root_symlink(Path::new("/Users")));
        assert!(!is_macos_system_root_symlink(Path::new("/var/folders")));
    }

    #[test]
    fn normalizes_leading_system_aliases_and_extracts_user_home() {
        assert_eq!(
            normalize_macos_system_root_prefix(Path::new("/var/folders/ab/test")),
            PathBuf::from("/private/var/folders/ab/test")
        );
        assert_eq!(
            normalize_macos_system_root_prefix(Path::new("/Users/alice/test")),
            PathBuf::from("/Users/alice/test")
        );
        assert_eq!(
            extract_macos_user_home_root(Path::new("/Users/alice/.zshrc")),
            Some(PathBuf::from("/Users/alice"))
        );
        assert_eq!(
            extract_macos_user_home_root(Path::new("/Users/Shared/file")),
            None
        );
        assert_eq!(
            extract_macos_user_home_root(Path::new("/Library/Application Support/ClaudeGuard")),
            None
        );
    }
}
