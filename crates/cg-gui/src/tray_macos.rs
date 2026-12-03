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
    render_tray_shield_argb,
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

fn status_rgb_for_tone(tone: TrayTone, paused: bool) -> (u8, u8, u8) {
    if paused {
        return (245, 158, 11); // Amber
    }
    match tone {
        TrayTone::Healthy => (16, 185, 129), // Emerald
        TrayTone::Tripped => (239, 68, 68),  // Crimson
        TrayTone::Warn => (245, 158, 11),    // Amber
    }
}

/// Renders a 44×44 (`@2x` Retina 22pt) RGBA shield icon using `tray_win::render_tray_shield_argb`.
fn build_tray_icon(tone: TrayTone, paused: bool) -> Result<Icon, String> {
    const DIM: u32 = 44;
    let argb = render_tray_shield_argb(DIM as usize, status_rgb_for_tone(tone, paused));
    let mut rgba = Vec::with_capacity(argb.len() * 4);
    for px in argb {
        let a = ((px >> 24) & 0xFF) as u8;
        let r = ((px >> 16) & 0xFF) as u8;
        let g = ((px >> 8) & 0xFF) as u8;
        let b = (px & 0xFF) as u8;
        rgba.push(r);
        rgba.push(g);
        rgba.push(b);
        rgba.push(a);
    }
    Icon::from_rgba(rgba, DIM, DIM).map_err(|e| format!("failed to build macOS tray icon: {e}"))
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
            .with_icon(icon_img)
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
            let _ = holder.0.set_icon(Some(new_icon));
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
