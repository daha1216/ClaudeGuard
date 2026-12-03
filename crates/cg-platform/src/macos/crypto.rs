//! macOS secret protection and AES-256-GCM cryptography backed by `ring`.
//!
//! Uses a distinct `CGMAC001` envelope (`Magic(8) || nonce(12) || tag(16) || ciphertext`)
//! sealed with a 256-bit key stored in a `0600` (`O_NOFOLLOW`) key file under the active
//! privilege domain (`/Library/Application Support/ClaudeGuard/.kek` for root LaunchDaemon,
//! `~/Library/Application Support/ClaudeGuard/.kek` for user console / tests). This avoids
//! interactive Keychain GUI prompts in headless daemons and automated tests.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use ring::aead::{Aad, LessSafeKey, Nonce, Tag, UnboundKey, AES_256_GCM};

use crate::crypto_win::{
    random_bytes, DpapiScope, AES256_KEY_LEN, AES_GCM_NONCE_LEN, AES_GCM_TAG_LEN, MAX_SECRET_BYTES,
};
use crate::traits::{PlatformError, PlatformResult};

const MACOS_SECRET_MAGIC: &[u8; 8] = b"CGMAC001";
const MACOS_SECRET_AAD: &[u8] = b"CGMAC001-secret-aad";

static KEK_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

fn kek_file_path(scope: DpapiScope) -> PlatformResult<PathBuf> {
    if let Ok(override_dir) = std::env::var("CG_DATA_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed).join(".kek"));
        }
    }
    if is_root() && matches!(scope, DpapiScope::LocalMachine) {
        return Ok(PathBuf::from("/Library/Application Support/ClaudeGuard/.kek"));
    }
    let home = std::env::var("HOME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| PlatformError::Io("HOME environment variable is not set".into()))?;
    Ok(PathBuf::from(home)
        .join("Library")
        .join("Application Support")
        .join("ClaudeGuard")
        .join(".kek"))
}

fn ensure_private_parent_dir(path: &Path) -> PlatformResult<()> {
    let parent = path
        .parent()
        .ok_or_else(|| PlatformError::Io("invalid KEK path without parent".into()))?;
    fs::create_dir_all(parent)
        .map_err(|e| PlatformError::Io(format!("failed to create {}: {e}", parent.display())))?;
    let meta = fs::symlink_metadata(parent)
        .map_err(|e| PlatformError::Io(format!("failed to stat {}: {e}", parent.display())))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(PlatformError::AccessDenied(format!(
            "refusing symlink or non-directory key parent: {}",
            parent.display()
        )));
    }
    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    Ok(())
}

fn load_or_create_kek(scope: DpapiScope) -> PlatformResult<[u8; AES256_KEY_LEN]> {
    let _guard = KEK_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let path = kek_file_path(scope)?;
    ensure_private_parent_dir(&path)?;

    if let Ok(mut file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
    {
        let mut buf = Vec::with_capacity(AES256_KEY_LEN);
        file.read_to_end(&mut buf)
            .map_err(|e| PlatformError::Io(format!("failed to read KEK {}: {e}", path.display())))?;
        if buf.len() == AES256_KEY_LEN {
            let mut key = [0u8; AES256_KEY_LEN];
            key.copy_from_slice(&buf);
            return Ok(key);
        }
        return Err(PlatformError::Io(format!(
            "corrupt KEK length {} in {}",
            buf.len(),
            path.display()
        )));
    }

    let mut key = [0u8; AES256_KEY_LEN];
    random_bytes(&mut key).map_err(PlatformError::Io)?;

    let tmp_path = path.with_extension(format!("kek.tmp.{}", std::process::id()));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(|e| PlatformError::Io(format!("failed to create KEK temp file: {e}")))?;
    f.write_all(&key)
        .and_then(|_| f.sync_all())
        .map_err(|e| PlatformError::Io(format!("failed to write KEK: {e}")))?;
    drop(f);
    fs::rename(&tmp_path, &path)
        .map_err(|e| PlatformError::Io(format!("failed to install KEK {}: {e}", path.display())))?;
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    Ok(key)
}

/// Encrypts `plaintext` with AES-256-GCM using `ring`, returning `(ciphertext, tag_16)`.
pub fn aes256_gcm_encrypt(
    key_32: &[u8; AES256_KEY_LEN],
    nonce_12: &[u8; AES_GCM_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; AES_GCM_TAG_LEN]), String> {
    let unbound = UnboundKey::new(&AES_256_GCM, key_32)
        .map_err(|_| "invalid AES-256-GCM key".to_string())?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(*nonce_12);
    let mut in_out = plaintext.to_vec();
    let tag: Tag = key
        .seal_in_place_separate_tag(nonce, Aad::from(aad), &mut in_out)
        .map_err(|_| "ring AES-256-GCM encrypt failed".to_string())?;
    let mut tag_16 = [0u8; AES_GCM_TAG_LEN];
    tag_16.copy_from_slice(tag.as_ref());
    Ok((in_out, tag_16))
}

/// Decrypts and authenticates `ciphertext` + `tag_16` with AES-256-GCM using `ring`.
pub fn aes256_gcm_decrypt(
    key_32: &[u8; AES256_KEY_LEN],
    nonce_12: &[u8; AES_GCM_NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    tag_16: &[u8; AES_GCM_TAG_LEN],
) -> Result<Vec<u8>, String> {
    let unbound = UnboundKey::new(&AES_256_GCM, key_32)
        .map_err(|_| "invalid AES-256-GCM key".to_string())?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(*nonce_12);
    let mut combined = Vec::with_capacity(ciphertext.len() + AES_GCM_TAG_LEN);
    combined.extend_from_slice(ciphertext);
    combined.extend_from_slice(tag_16);
    let plain = key
        .open_in_place(nonce, Aad::from(aad), &mut combined)
        .map_err(|_| "AES-256-GCM authentication failed (wrong key or tampered data)".to_string())?;
    Ok(plain.to_vec())
}

/// Protects sensitive bytes on macOS with AES-256-GCM under the local KEK (`CGMAC001` envelope).
pub fn protect_bytes(plaintext: &[u8], scope: DpapiScope) -> PlatformResult<Vec<u8>> {
    if plaintext.len() > MAX_SECRET_BYTES {
        return Err(PlatformError::InvalidInput(format!(
            "secret length {} exceeds {MAX_SECRET_BYTES} bytes",
            plaintext.len()
        )));
    }
    let kek = load_or_create_kek(scope)?;
    let mut nonce = [0u8; AES_GCM_NONCE_LEN];
    random_bytes(&mut nonce).map_err(PlatformError::Io)?;
    let (ciphertext, tag) = aes256_gcm_encrypt(&kek, &nonce, MACOS_SECRET_AAD, plaintext)
        .map_err(PlatformError::Io)?;
    let mut out =
        Vec::with_capacity(MACOS_SECRET_MAGIC.len() + AES_GCM_NONCE_LEN + AES_GCM_TAG_LEN + ciphertext.len());
    out.extend_from_slice(MACOS_SECRET_MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Unprotects a `CGMAC001` secret blob on macOS.
pub fn unprotect_bytes(blob: &[u8]) -> PlatformResult<Vec<u8>> {
    let header_len = MACOS_SECRET_MAGIC.len() + AES_GCM_NONCE_LEN + AES_GCM_TAG_LEN;
    if blob.len() < header_len {
        return Err(PlatformError::InvalidInput(
            "macOS secret blob is too short".into(),
        ));
    }
    if &blob[..8] != MACOS_SECRET_MAGIC {
        return Err(PlatformError::InvalidInput(
            "macOS secret blob magic mismatch (expected CGMAC001)".into(),
        ));
    }
    let mut nonce = [0u8; AES_GCM_NONCE_LEN];
    nonce.copy_from_slice(&blob[8..20]);
    let mut tag = [0u8; AES_GCM_TAG_LEN];
    tag.copy_from_slice(&blob[20..36]);
    let ciphertext = &blob[36..];

    let kek = load_or_create_kek(DpapiScope::LocalMachine)?;
    aes256_gcm_decrypt(&kek, &nonce, MACOS_SECRET_AAD, ciphertext, &tag)
        .map_err(|e| PlatformError::AccessDenied(format!("failed to decrypt macOS secret: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes256_gcm_roundtrip_and_tamper_rejection() {
        let key = [0x42u8; 32];
        let nonce = [0x11u8; 12];
        let aad = b"test-aad";
        let plain = b"claudeguard-macos-secret-payload";
        let (mut ct, tag) = aes256_gcm_encrypt(&key, &nonce, aad, plain).expect("encrypt");
        let dec = aes256_gcm_decrypt(&key, &nonce, aad, &ct, &tag).expect("decrypt");
        assert_eq!(dec, plain);

        ct[0] ^= 0xFF;
        assert!(aes256_gcm_decrypt(&key, &nonce, aad, &ct, &tag).is_err());
    }

    #[test]
    fn protect_and_unprotect_roundtrip() {
        let secret = b"feishu-webhook-secret-12345";
        let blob = protect_bytes(secret, DpapiScope::LocalMachine).expect("protect");
        assert!(blob.starts_with(MACOS_SECRET_MAGIC));
        assert_ne!(&blob[36..], secret);
        let plain = unprotect_bytes(&blob).expect("unprotect");
        assert_eq!(plain, secret);
    }
}
