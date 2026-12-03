//! Native macOS desktop notification delivery via Notification Center (`osascript` argv-safe).
//!
//! Uses `on run argv` so title/body strings are passed strictly as process arguments rather than
//! interpolated into AppleScript source, eliminating any script-injection risk.

use std::process::Command;

use crate::traits::{PlatformError, PlatformResult};

const NOTIFY_APPLESCRIPT: &str =
    "on run argv\n  display notification (item 2 of argv) with title (item 1 of argv)\nend run";

/// Sanitizes title/body for macOS Notification Center (non-empty, control chars stripped, bounded).
pub fn sanitize_notification_text(raw: &str, fallback: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|ch| match ch {
            '\r' | '\n' | '\t' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return fallback.to_string();
    }
    trimmed.chars().take(max_chars).collect()
}

/// Posts a native macOS Notification Center banner.
pub fn send_notification(title: &str, body: &str) -> PlatformResult<()> {
    let safe_title = sanitize_notification_text(title, "ClaudeGuard", 120);
    let safe_body = sanitize_notification_text(body, &safe_title, 400);

    let status = Command::new("/usr/bin/osascript")
        .args(["-e", NOTIFY_APPLESCRIPT, "--", &safe_title, &safe_body])
        .status()
        .map_err(|e| PlatformError::Io(format!("failed to invoke osascript notification: {e}")))?;

    if status.success() {
        Ok(())
    } else {
        Err(PlatformError::Io(format!(
            "osascript notification exited with status {status}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_control_characters_and_empty_inputs() {
        assert_eq!(sanitize_notification_text("   ", "ClaudeGuard", 64), "ClaudeGuard");
        assert_eq!(
            sanitize_notification_text("Line1\nLine2\t\"quoted\"", "fallback", 64),
            "Line1 Line2 \"quoted\""
        );
    }
}
