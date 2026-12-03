//! Native macOS Menu Bar status item (`NSStatusItem` via `tray-icon`) & single-instance lock.
//!
//! Reuses `tray_win::render_tray_shield_argb` so the macOS menu bar shield matches the exact
//! dynamic status gem colors (Healthy / Warn / Tripped) of the Windows system tray.

use std::fs::{File, OpenOptions};
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

use crate::tray_win::{
    HotkeyRegistrationReport, LogicalRect, TrayChannel, TrayEvent, TrayTone, TrayVaultMenuItem,
};

const MENU_ID_OPEN_CONSOLE: &str = "cg.open_console";
const MENU_ID_TOGGLE_HUD: &str = "cg.toggle_hud";
const MENU_ID_RECHECK: &str = "cg.recheck_now";
const MENU_ID_TOGGLE_PAUSE: &str = "cg.toggle_pause";
const MENU_ID_SWEEP_ORPHANS: &str = "cg.sweep_orphans";
const MENU_ID_PANIC_LOCKDOWN: &str = "cg.panic_lockdown";
const MENU_ID_SAFE_EXIT: &str = "cg.safe_exit";
const MENU_ID_QUIT_GUI: &str = "cg.quit_gui";

/// Advisory `flock` single-instance lock held for the lifetime of `claudeguard-gui`.
pub struct SingleInstanceGuard {
    _file: File,
}

pub enum SingleInstanceOutcome {
    Acquired(SingleInstanceGuard),
    AlreadyRunning,
}

fn single_instance_lock_path() -> PathBuf {
    let base = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    base.join("Library")
        .join("Application Support")
        .join("ClaudeGuard")
        .join("run")
        .join("gui.lock")
}

/// Acquires a non-blocking `flock` lock so launching `ClaudeGuard.app` twice does not spawn
/// duplicate GUI instances.
pub fn acquire_single_instance() -> SingleInstanceOutcome {
    let lock_path = single_instance_lock_path();
    if let Some(parent) = lock_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let Ok(file) = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(&lock_path)
    else {
        // Fallback: do not block GUI launch if lock file cannot be opened.
        let tmp = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open("/tmp/claudeguard-gui.lock");
        return match tmp {
            Ok(f) => SingleInstanceOutcome::Acquired(SingleInstanceGuard { _file: f }),
            Err(_) => SingleInstanceOutcome::AlreadyRunning,
        };
    };

    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        SingleInstanceOutcome::Acquired(SingleInstanceGuard { _file: file })
    } else {
        SingleInstanceOutcome::AlreadyRunning
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShieldGlyph {
    Check,
    Exclaim,
    Cross,
}

fn glyph_for_tone(tone: TrayTone, paused: bool) -> ShieldGlyph {
    if paused {
        return ShieldGlyph::Exclaim;
    }
    match tone {
        TrayTone::Healthy => ShieldGlyph::Check,
        TrayTone::Warn => ShieldGlyph::Exclaim,
        TrayTone::Tripped => ShieldGlyph::Cross,
    }
}

fn dist_to_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let vx = bx - ax;
    let vy = by - ay;
    let wx = px - ax;
    let wy = py - ay;
    let len2 = vx * vx + vy * vy;
    let t = if len2 > 1e-6 {
        ((wx * vx + wy * vy) / len2).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let dx = px - (ax + t * vx);
    let dy = py - (ay + t * vy);
    (dx * dx + dy * dy).sqrt()
}

/// Signed distance to a crisp Apple SF-Symbol-proportioned shield in normalized `[-1, 1]` coords.
/// Negative inside, positive outside.
fn shield_sdf(x: f32, y: f32) -> f32 {
    let ax = x.abs();
    // Top crest arches gently from (0, -0.76) down to shoulder (0.58, -0.58).
    let top_y = -0.76 + 0.18 * (ax / 0.58).min(1.25).powf(1.35);
    let d_top = top_y - y;

    // Side & tapered bottom profile: vertical down to y = -0.02, then smooth taper to tip (0, 0.78).
    let half_w = if y <= -0.02 {
        0.58
    } else {
        let t = ((y + 0.02) / 0.80).clamp(0.0, 1.0);
        0.58 * (1.0 - t * t).max(0.0).powf(0.62)
    };
    let d_side = ax - half_w;
    let d_bottom = y - 0.78;

    // Rounded corner blend so shoulders and bottom tip look smooth like SF Symbols.
    let raw = d_top.max(d_side).max(d_bottom);
    raw - 0.035
}

/// Distance to the cutout symbol inside the shield (`✓`, `!`, or `×`).
fn glyph_cutout_dist(x: f32, y: f32, glyph: ShieldGlyph) -> f32 {
    match glyph {
        ShieldGlyph::Check => {
            let s1 = dist_to_segment(x, y, -0.24, 0.02, -0.05, 0.22);
            let s2 = dist_to_segment(x, y, -0.05, 0.22, 0.27, -0.20);
            s1.min(s2) - 0.068
        }
        ShieldGlyph::Exclaim => {
            let bar = dist_to_segment(x, y, 0.0, -0.26, 0.0, 0.08) - 0.068;
            let dot = (x * x + (y - 0.26) * (y - 0.26)).sqrt() - 0.078;
            bar.min(dot)
        }
        ShieldGlyph::Cross => {
            let s1 = dist_to_segment(x, y, -0.20, -0.20, 0.20, 0.20);
            let s2 = dist_to_segment(x, y, 0.20, -0.20, -0.20, 0.20);
            s1.min(s2) - 0.066
        }
    }
}

/// Renders a crisp 36×36 (`@2x` 18pt) macOS monochrome template shield icon (`checkmark.shield.fill` style).
/// macOS AppKit automatically tints template icons black on light menu bars and white on dark menu bars.
fn build_tray_icon(tone: TrayTone, paused: bool) -> Result<Icon, String> {
    const DIM: usize = 36;
    const SS: usize = 4;
    let glyph = glyph_for_tone(tone, paused);
    let mut rgba = vec![0u8; DIM * DIM * 4];
    let inv_total = 1.0 / (SS * SS) as f32;

    for py in 0..DIM {
        for px in 0..DIM {
            let mut cov = 0.0_f32;
            for sy in 0..SS {
                for sx in 0..SS {
                    let u = (px as f32 + (sx as f32 + 0.5) / SS as f32) / DIM as f32;
                    let v = (py as f32 + (sy as f32 + 0.5) / SS as f32) / DIM as f32;
                    // Map [0, 1] -> [-1.12, 1.12] to leave native macOS menu bar breathing room.
                    let x = (u * 2.0 - 1.0) * 1.12;
                    let y = (v * 2.0 - 1.0) * 1.12;
                    let inside_shield = shield_sdf(x, y) < 0.0;
                    let inside_cutout = glyph_cutout_dist(x, y, glyph) < 0.0;
                    if inside_shield && !inside_cutout {
                        cov += 1.0;
                    }
                }
            }
            let alpha = (cov * inv_total * 255.0).round().clamp(0.0, 255.0) as u8;
            let off = (py * DIM + px) * 4;
            // Template icons use alpha mask; RGB is pure black/white (macOS ignores RGB when template=true).
            rgba[off] = 0;
            rgba[off + 1] = 0;
            rgba[off + 2] = 0;
            rgba[off + 3] = alpha;
        }
    }
    Icon::from_rgba(rgba, DIM as u32, DIM as u32)
        .map_err(|e| format!("failed to build macOS template tray icon: {e}"))
}

fn build_tray_menu() -> Result<Menu, String> {
    let menu = Menu::new();
    let items: &[&dyn tray_icon::menu::IsMenuItem] = &[
        &MenuItem::with_id(MenuId::new(MENU_ID_OPEN_CONSOLE), "打开 ClaudeGuard 控制台", true, None),
        &MenuItem::with_id(MenuId::new(MENU_ID_TOGGLE_HUD), "切换快捷 HUD 面板", true, None),
        &PredefinedMenuItem::separator(),
        &MenuItem::with_id(MenuId::new(MENU_ID_RECHECK), "立即核验出口", true, None),
        &MenuItem::with_id(MenuId::new(MENU_ID_TOGGLE_PAUSE), "暂停 / 恢复守护", true, None),
        &MenuItem::with_id(MenuId::new(MENU_ID_SWEEP_ORPHANS), "清理孤儿进程", true, None),
        &PredefinedMenuItem::separator(),
        &MenuItem::with_id(MenuId::new(MENU_ID_PANIC_LOCKDOWN), "一键紧急熔断", true, None),
        &PredefinedMenuItem::separator(),
        &MenuItem::with_id(MenuId::new(MENU_ID_SAFE_EXIT), "安全退出（解除防护）", true, None),
        &MenuItem::with_id(MenuId::new(MENU_ID_QUIT_GUI), "仅退出界面（后台继续守护）", true, None),
    ];
    menu.append_items(items)
        .map_err(|e| format!("failed to populate macOS tray menu: {e}"))?;
    Ok(menu)
}

struct MainThreadTrayIcon(TrayIcon);
// SAFETY: `TrayHandle` is created and mutated exclusively on the GPUI main thread in `app.rs`.
unsafe impl Send for MainThreadTrayIcon {}
unsafe impl Sync for MainThreadTrayIcon {}

/// Live macOS Menu Bar status item handle.
///
/// Lazily constructs `NSStatusItem` on the first `set_status` call (inside `gpui::application().run(...)`)
/// so `tray-icon` never calls `[NSApplication sharedApplication]` before `GPUIApplication` registers itself.
pub struct TrayHandle {
    icon: Mutex<Option<MainThreadTrayIcon>>,
    channel: TrayChannel,
    stop_flag: Arc<AtomicBool>,
    listener_thread: Option<JoinHandle<()>>,
}

impl TrayHandle {
    pub fn start(channel: TrayChannel) -> Result<Self, String> {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop_flag);
        let thread_channel = channel.clone();
        let listener_thread = std::thread::Builder::new()
            .name("cg-macos-tray-events".to_string())
            .spawn(move || {
                let menu_rx = MenuEvent::receiver();
                while !thread_stop.load(Ordering::Relaxed) {
                    while let Ok(ev) = menu_rx.try_recv() {
                        let mapped = match ev.id.0.as_str() {
                            MENU_ID_OPEN_CONSOLE => Some(TrayEvent::OpenConsole),
                            MENU_ID_TOGGLE_HUD => Some(TrayEvent::ToggleHud),
                            MENU_ID_RECHECK => Some(TrayEvent::RecheckNow),
                            MENU_ID_TOGGLE_PAUSE => Some(TrayEvent::TogglePause),
                            MENU_ID_SWEEP_ORPHANS => Some(TrayEvent::SweepOrphans),
                            MENU_ID_PANIC_LOCKDOWN => Some(TrayEvent::PanicLockdown),
                            MENU_ID_SAFE_EXIT => Some(TrayEvent::SafeExit),
                            MENU_ID_QUIT_GUI => Some(TrayEvent::QuitGuiOnly),
                            _ => None,
                        };
                        if let Some(tray_ev) = mapped {
                            thread_channel.send(tray_ev);
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(80));
                }
            })
            .ok();

        Ok(Self {
            icon: Mutex::new(None),
            channel,
            stop_flag,
            listener_thread,
        })
    }

    fn ensure_attached(&self, tone: TrayTone, paused: bool, tooltip: &str) {
        let Ok(mut guard) = self.icon.lock() else {
            return;
        };
        if guard.is_some() {
            return;
        }
        let _ = &self.channel;
        let Ok(menu) = build_tray_menu() else {
            return;
        };
        let Ok(icon_img) = build_tray_icon(tone, paused) else {
            return;
        };
        if let Ok(tray) = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip(tooltip)
            .with_icon_templated(icon_img)
            .with_menu_on_left_click(true)
            .build()
        {
            *guard = Some(MainThreadTrayIcon(tray));
        }
    }

    pub fn set_status(&self, tone: TrayTone, paused: bool, tooltip: &str) {
        self.ensure_attached(tone, paused, tooltip);
        let Ok(guard) = self.icon.lock() else {
            return;
        };
        let Some(ref holder) = *guard else {
            return;
        };
        if let Ok(new_icon) = build_tray_icon(tone, paused) {
            let _ = holder.0.set_icon_templated(Some(new_icon));
        }
        let _ = holder.0.set_tooltip(Some(tooltip));
    }

    pub fn show_balloon(&self, title: &str, body: &str, _is_error: bool) {
        let safe_title = if title.trim().is_empty() {
            "ClaudeGuard"
        } else {
            title.trim()
        };
        let safe_body = if body.trim().is_empty() {
            safe_title
        } else {
            body.trim()
        };
        let script =
            "on run argv\n  display notification (item 2 of argv) with title (item 1 of argv)\nend run";
        let t = safe_title.to_string();
        let b = safe_body.to_string();
        let _ = std::thread::spawn(move || {
            let _ = Command::new("/usr/bin/osascript")
                .args(["-e", script, "--", &t, &b])
                .status();
        });
    }

    pub fn sync_hotkeys(&self, _enabled: bool, _panic_chord: &str, _hud_chord: &str) {}

    pub fn hotkey_report(&self) -> HotkeyRegistrationReport {
        HotkeyRegistrationReport::default()
    }

    pub fn sync_vault_menu(&self, _items: Vec<TrayVaultMenuItem>) {}

    pub fn shutdown(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Ok(mut guard) = self.icon.lock() {
            guard.take();
        }
        if let Some(handle) = self.listener_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for TrayHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub fn primary_work_area_logical(_scale_factor: f32) -> LogicalRect {
    LogicalRect {
        x: 0.0,
        y: 28.0,
        width: 1440.0,
        height: 872.0,
    }
}

pub fn apply_win11_round_corners(_window_title: &str, _border_rgb: u32) {}

pub fn minimize_window_smooth(_window_title: &str) -> bool {
    false
}

pub fn toggle_maximize_window_smooth(_window_title: &str) -> bool {
    false
}

pub fn ensure_window_on_screen(_window_title: &str) -> bool {
    false
}

pub fn restore_window_if_minimized(_title: &str) -> bool {
    false
}

pub fn query_windows_reduce_motion() -> bool {
    false
}

pub fn signal_existing_tray_instance(
    _is_demo: bool,
    _start_hud: bool,
    _start_in_tray: bool,
) -> bool {
    false
}

/// Toggles macOS Dock icon visibility by switching `NSApplication` between
/// `NSApplicationActivationPolicyRegular` (0, visible in Dock & Cmd+Tab) and
/// `NSApplicationActivationPolicyAccessory` (1, menu bar only, hidden from Dock).
pub fn set_dock_icon_visible(visible: bool) {
    use std::ffi::{c_char, c_void};

    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
    }

    const NS_APPLICATION_ACTIVATION_POLICY_REGULAR: isize = 0;
    const NS_APPLICATION_ACTIVATION_POLICY_ACCESSORY: isize = 1;

    unsafe {
        let cls = objc_getClass(c"NSApplication".as_ptr());
        if cls.is_null() {
            return;
        }
        let sel_shared = sel_registerName(c"sharedApplication".as_ptr());
        let send_id: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
            std::mem::transmute(objc_msgSend as *const c_void);
        let app = send_id(cls, sel_shared);
        if app.is_null() {
            return;
        }

        let policy = if visible {
            NS_APPLICATION_ACTIVATION_POLICY_REGULAR
        } else {
            NS_APPLICATION_ACTIVATION_POLICY_ACCESSORY
        };
        let sel_set_policy = sel_registerName(c"setActivationPolicy:".as_ptr());
        let send_policy: unsafe extern "C" fn(*mut c_void, *mut c_void, isize) -> i8 =
            std::mem::transmute(objc_msgSend as *const c_void);
        let _ = send_policy(app, sel_set_policy, policy);

        if visible {
            let sel_activate = sel_registerName(c"activateIgnoringOtherApps:".as_ptr());
            let send_activate: unsafe extern "C" fn(*mut c_void, *mut c_void, i8) =
                std::mem::transmute(objc_msgSend as *const c_void);
            send_activate(app, sel_activate, 1);
        }
    }
}
