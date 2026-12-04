//! Native macOS timezone & locale reader.
//!
//! Maps IANA timezone identifiers from `/etc/localtime` to Windows timezone keys so `cg-core`'s
//! `envcheck` consistency engine works 1:1 without modifying upstream rules.

use std::process::Command;

use crate::env_win::{split_locale, tz_label, EnvInfo};

/// Maps common IANA timezone names to their Windows timezone key equivalents.
pub fn iana_to_windows_tz(iana: &str) -> String {
    match iana.trim() {
        "Asia/Shanghai" | "Asia/Chongqing" | "Asia/Harbin" | "Asia/Urumqi" | "Asia/Hong_Kong"
        | "Asia/Macau" => "China Standard Time",
        "Asia/Taipei" => "Taipei Standard Time",
        "Asia/Tokyo" => "Tokyo Standard Time",
        "Asia/Seoul" => "Korea Standard Time",
        "Asia/Singapore" | "Asia/Kuala_Lumpur" => "Singapore Standard Time",
        "Asia/Bangkok" | "Asia/Ho_Chi_Minh" | "Asia/Jakarta" => "SE Asia Standard Time",
        "Asia/Kolkata" | "Asia/Calcutta" => "India Standard Time",
        "Asia/Dubai" => "Arabian Standard Time",
        "Asia/Jerusalem" => "Israel Standard Time",
        "Europe/Istanbul" => "Turkey Standard Time",
        "Europe/Moscow" => "Russian Standard Time",
        "Europe/London" | "UTC" | "Etc/UTC" => "GMT Standard Time",
        "Europe/Amsterdam" | "Europe/Berlin" | "Europe/Frankfurt" | "Europe/Zurich" => {
            "W. Europe Standard Time"
        }
        "Europe/Paris" | "Europe/Madrid" | "Europe/Brussels" => "Romance Standard Time",
        "Europe/Warsaw" | "Europe/Prague" => "Central European Standard Time",
        "America/Los_Angeles" | "America/Vancouver" | "US/Pacific" => "Pacific Standard Time",
        "America/Denver" | "America/Phoenix" | "US/Mountain" => "Mountain Standard Time",
        "America/Chicago" | "US/Central" => "Central Standard Time",
        "America/New_York" | "America/Toronto" | "US/Eastern" => "Eastern Standard Time",
        "America/Mexico_City" => "Central Standard Time (Mexico)",
        "America/Sao_Paulo" => "E. South America Standard Time",
        "Australia/Sydney" | "Australia/Melbourne" => "AUS Eastern Standard Time",
        "Pacific/Auckland" => "New Zealand Standard Time",
        "Africa/Johannesburg" => "South Africa Standard Time",
        other => other,
    }
    .to_string()
}

fn read_iana_timezone() -> String {
    if let Ok(target) = std::fs::read_link("/etc/localtime") {
        let s = target.to_string_lossy();
        if let Some((_, zone)) = s.split_once("zoneinfo/") {
            let trimmed = zone.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    if let Ok(tz) = std::env::var("TZ") {
        let trimmed = tz.trim().trim_start_matches(':');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "UTC".to_string()
}

fn current_utc_offset_min() -> i32 {
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if !libc::localtime_r(&now, &mut tm).is_null() {
            return (tm.tm_gmtoff / 60) as i32;
        }
    }
    0
}

fn read_system_locale() -> String {
    if let Ok(out) = Command::new("/usr/bin/defaults")
        .args(["read", "-g", "AppleLocale"])
        .output()
    {
        if out.status.success() {
            let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
            // Strip `@rg=...` / `@calendar=...` ICU modifiers if present.
            let clean = raw.split('@').next().unwrap_or(&raw).trim();
            if !clean.is_empty() {
                return clean.replace('_', "-");
            }
        }
    }
    for var in ["LC_ALL", "LANG"] {
        if let Ok(val) = std::env::var(var) {
            let clean = val.split('.').next().unwrap_or(&val).trim();
            if !clean.is_empty() && !clean.eq_ignore_ascii_case("C") {
                return clean.replace('_', "-");
            }
        }
    }
    "en-US".to_string()
}

/// Reads macOS timezone & locale into `EnvInfo`.
pub fn read_env_info() -> EnvInfo {
    let iana = read_iana_timezone();
    let tz_key = iana_to_windows_tz(&iana);
    let label = tz_label(&tz_key);
    let utc_offset_min = current_utc_offset_min();
    let locale = read_system_locale();
    let (lang, region) = split_locale(&locale);
    EnvInfo {
        tz_key,
        tz_label: label,
        utc_offset_min,
        locale,
        lang,
        region,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_iana_timezones_and_reads_live_env() {
        assert_eq!(iana_to_windows_tz("America/Los_Angeles"), "Pacific Standard Time");
        assert_eq!(iana_to_windows_tz("Asia/Shanghai"), "China Standard Time");
        let info = read_env_info();
        assert!(!info.tz_key.is_empty());
        assert!(!info.locale.is_empty());
    }
}
