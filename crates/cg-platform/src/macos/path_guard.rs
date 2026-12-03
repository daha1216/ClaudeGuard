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
    fn normalizes_leading_system_aliases() {
        assert_eq!(
            normalize_macos_system_root_prefix(Path::new("/var/folders/ab/test")),
            PathBuf::from("/private/var/folders/ab/test")
        );
        assert_eq!(
            normalize_macos_system_root_prefix(Path::new("/Users/alice/test")),
            PathBuf::from("/Users/alice/test")
        );
    }
}
