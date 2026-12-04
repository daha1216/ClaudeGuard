//! Native macOS Unix Domain Socket IPC server and client.
//!
//! Mirrors `ipc_pipe.rs` (`PipeServer`, `PipeClient`, `send_request`) using the exact same
//! 4-byte LE length-prefixed JSON framing (`cg-protocol`) with `getpeereid` peer UID verification,
//! `0700`/`0600` private socket directory permissions, 256 KiB request cap, and strict I/O timeouts.

use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::coordinator::CoordinatorHandle;
use crate::ipc_pipe::{
    is_readonly_pipe_request, PipeError, MAX_PIPE_INSTANCES, MAX_REQUEST_FRAME_BYTES,
};
use crate::protocol::{
    decode_frame, encode_frame, ErrorCode, FrameError, PipeRequest, PipeResponse,
    DEFAULT_PIPE_NAME, MAX_FRAME_BYTES,
};

const MAX_REQUESTS_PER_CONNECTION: usize = 256;
const MAX_CONNECTION_LIFETIME_SECS: u64 = 60;
const SERVER_IO_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_CLIENT_TIMEOUT_MS: u32 = 15_000;
const ROOT_SOCKET_DIR: &str = "/var/run/claudeguard";
const ROOT_SOCKET_FILE: &str = "/var/run/claudeguard/claudeguard.sock";

/// Placeholder guard matching `ipc_pipe::SecurityDescriptorGuard` API on macOS.
pub struct SecurityDescriptorGuard;

impl SecurityDescriptorGuard {
    pub fn is_valid(&self) -> bool {
        true
    }
}

/// Placeholder matching `ipc_pipe::build_pipe_security_attributes` API on macOS.
pub fn build_pipe_security_attributes(_sddl: &str) -> Result<SecurityDescriptorGuard, PipeError> {
    Ok(SecurityDescriptorGuard)
}

fn current_euid() -> u32 {
    unsafe { libc::geteuid() }
}

fn peer_uid(stream: &UnixStream) -> Option<u32> {
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
    if rc == 0 {
        Some(euid)
    } else {
        None
    }
}

fn user_socket_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join("Library")
                .join("Application Support")
                .join("ClaudeGuard")
                .join("run");
        }
    }
    std::env::temp_dir().join(format!("claudeguard-run-{}", current_euid()))
}

fn strip_pipe_prefix(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix(r"\\.\pipe\") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix(r"\\?\pipe\") {
        rest
    } else {
        trimmed.trim_start_matches(['\\', '/'])
    }
}

fn sanitize_socket_stem(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "claudeguard".to_string()
    } else {
        cleaned
    }
}

/// Resolves a logical `pipe_name` (such as `\\.\pipe\ClaudeGuardV4` or an explicit `/path.sock`)
/// to its macOS Unix Domain Socket path.
///
/// For `for_client == true` on the default endpoint, prefers the root LaunchDaemon socket
/// `/var/run/claudeguard/claudeguard.sock` if it exists, otherwise falls back to the current
/// user's private socket directory.
pub fn resolve_unix_socket_path(pipe_name: &str, for_client: bool) -> PathBuf {
    let trimmed = pipe_name.trim();
    if trimmed.starts_with('/') {
        return PathBuf::from(trimmed);
    }
    let tail = strip_pipe_prefix(trimmed);
    let default_tail = strip_pipe_prefix(DEFAULT_PIPE_NAME);
    if tail.is_empty() || tail.eq_ignore_ascii_case(default_tail) {
        if for_client && Path::new(ROOT_SOCKET_FILE).exists() {
            return PathBuf::from(ROOT_SOCKET_FILE);
        }
        if !for_client && current_euid() == 0 {
            return PathBuf::from(ROOT_SOCKET_FILE);
        }
        return user_socket_dir().join("claudeguard.sock");
    }

    let dir = user_socket_dir();
    let stem = sanitize_socket_stem(tail);
    let candidate = dir.join(format!("{stem}.sock"));
    // macOS sockaddr_un.sun_path limit is 104 bytes including NUL.
    if candidate.to_string_lossy().len() <= 96 {
        candidate
    } else {
        let hash = cg_platform::crypto_win::sha256_hex(tail.as_bytes());
        dir.join(format!("cg-{}.sock", &hash[..16]))
    }
}

fn prepare_socket_dir(socket_path: &Path, is_root_prod: bool) -> Result<(), PipeError> {
    let parent = socket_path
        .parent()
        .ok_or_else(|| PipeError::AccessDenied("invalid unix socket path without parent".into()))?;
    fs::create_dir_all(parent).map_err(|e| {
        PipeError::AccessDenied(format!(
            "failed to create socket dir {}: {e}",
            parent.display()
        ))
    })?;
    let meta = fs::symlink_metadata(parent).map_err(|e| {
        PipeError::AccessDenied(format!(
            "failed to stat socket dir {}: {e}",
            parent.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(PipeError::AccessDenied(format!(
            "refusing symlink or non-directory socket parent: {}",
            parent.display()
        )));
    }
    let mode = if is_root_prod { 0o755 } else { 0o700 };
    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(mode));
    Ok(())
}

fn is_peer_authorized(server_uid: u32, client_uid: u32) -> bool {
    if server_uid == 0 {
        // Root LaunchDaemon: allow root or regular local macOS user accounts (UID >= 500) to connect
        // for read-only inspection; mutating requests are further gated by `is_mutating_peer_authorized`.
        client_uid == 0 || client_uid >= 500
    } else {
        // User-scoped --console daemon: only same user or root.
        client_uid == server_uid || client_uid == 0
    }
}

fn active_console_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata("/dev/console").ok()?;
    let uid = meta.uid();
    (uid >= 500).then_some(uid)
}

fn is_mutating_peer_authorized(server_uid: u32, client_uid: u32, console_uid: Option<u32>) -> bool {
    if server_uid == 0 {
        client_uid == 0 || console_uid == Some(client_uid)
    } else {
        client_uid == server_uid || client_uid == 0
    }
}

fn read_frame_from_stream<R: Read>(
    reader: &mut R,
    max_payload: usize,
) -> Result<Vec<u8>, PipeError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(PipeError::Disconnected);
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            return Err(PipeError::BusyTimeout(format!(
                "socket read timed out: {e}"
            )));
        }
        Err(e) => {
            return Err(PipeError::Win32 {
                code: e.raw_os_error().unwrap_or(0) as u32,
                context: format!("unix socket read header: {e}"),
            });
        }
    }
    let payload_len = u32::from_le_bytes(len_buf) as usize;
    if payload_len == 0 {
        return Err(PipeError::Frame(FrameError::ZeroLength));
    }
    if payload_len > max_payload {
        return Err(PipeError::Frame(FrameError::TooLarge {
            len: payload_len,
            max: max_payload,
        }));
    }
    let mut frame = Vec::with_capacity(4 + payload_len);
    frame.extend_from_slice(&len_buf);
    frame.resize(4 + payload_len, 0);
    reader
        .read_exact(&mut frame[4..])
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::UnexpectedEof => PipeError::Disconnected,
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
                PipeError::BusyTimeout(format!("socket payload read timed out: {e}"))
            }
            _ => PipeError::Win32 {
                code: e.raw_os_error().unwrap_or(0) as u32,
                context: format!("unix socket read payload: {e}"),
            },
        })?;
    Ok(frame)
}

fn write_all_stream<W: Write>(writer: &mut W, bytes: &[u8]) -> Result<(), PipeError> {
    writer.write_all(bytes).map_err(|e| match e.kind() {
        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset => {
            PipeError::Disconnected
        }
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
            PipeError::BusyTimeout(format!("socket write timed out: {e}"))
        }
        _ => PipeError::Win32 {
            code: e.raw_os_error().unwrap_or(0) as u32,
            context: format!("unix socket write: {e}"),
        },
    })
}

fn handle_client_connection(
    mut stream: UnixStream,
    coordinator: CoordinatorHandle,
    stop: Arc<AtomicBool>,
    server_uid: u32,
    active_conns: Arc<AtomicUsize>,
) {
    struct ConnDrop(Arc<AtomicUsize>);
    impl Drop for ConnDrop {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }
    let _drop_guard = ConnDrop(active_conns);

    let Some(client_uid) = peer_uid(&stream) else {
        return;
    };
    if !is_peer_authorized(server_uid, client_uid) {
        return;
    }
    let _ = stream.set_read_timeout(Some(SERVER_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SERVER_IO_TIMEOUT));

    let started = Instant::now();
    for _ in 0..MAX_REQUESTS_PER_CONNECTION {
        if stop.load(Ordering::Acquire)
            || started.elapsed() >= Duration::from_secs(MAX_CONNECTION_LIFETIME_SECS)
        {
            break;
        }
        let frame = match read_frame_from_stream(&mut stream, MAX_REQUEST_FRAME_BYTES) {
            Ok(f) => f,
            Err(PipeError::Disconnected) | Err(PipeError::BusyTimeout(_)) => break,
            Err(PipeError::Frame(err)) => {
                let resp = PipeResponse::Error {
                    code: ErrorCode::InvalidRequest,
                    message: format!("帧校验失败：{err}"),
                    receipt: None,
                };
                if let Ok(encoded) = encode_frame(&resp) {
                    let _ = write_all_stream(&mut stream, &encoded);
                }
                break;
            }
            Err(_) => break,
        };

        let req: PipeRequest = match decode_frame(&frame) {
            Ok(req) => req,
            Err(err) => {
                let resp = PipeResponse::Error {
                    code: ErrorCode::InvalidRequest,
                    message: format!("请求反序列化失败：{err}"),
                    receipt: None,
                };
                if let Ok(encoded) = encode_frame(&resp) {
                    let _ = write_all_stream(&mut stream, &encoded);
                }
                break;
            }
        };

        if server_uid == 0
            && !is_readonly_pipe_request(&req)
            && !is_mutating_peer_authorized(server_uid, client_uid, active_console_uid())
        {
            let resp = PipeResponse::Error {
                code: ErrorCode::InvalidRequest,
                message: "拒绝跨用户修改：仅当前活跃桌面控制台用户或 root 可修改守护策略".into(),
                receipt: None,
            };
            if let Ok(encoded) = encode_frame(&resp) {
                let _ = write_all_stream(&mut stream, &encoded);
            }
            continue;
        }

        let resp = coordinator.dispatch(req);
        let encoded = match encode_frame(&resp) {
            Ok(bytes) => bytes,
            Err(err) => {
                let fallback = PipeResponse::Error {
                    code: ErrorCode::Internal,
                    message: format!("响应编码失败：{err}"),
                    receipt: None,
                };
                match encode_frame(&fallback) {
                    Ok(bytes) => bytes,
                    Err(_) => break,
                }
            }
        };
        if write_all_stream(&mut stream, &encoded).is_err() {
            break;
        }
    }
}

/// Multi-client Unix Domain Socket IPC server mirroring `ipc_pipe::PipeServer`.
pub struct PipeServer {
    pipe_name: String,
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl PipeServer {
    pub fn start(pipe_name: &str, coordinator: CoordinatorHandle) -> Result<Self, PipeError> {
        let socket_path = resolve_unix_socket_path(pipe_name, false);
        let server_uid = current_euid();
        let is_root_prod = server_uid == 0 && socket_path.starts_with(Path::new(ROOT_SOCKET_DIR));
        prepare_socket_dir(&socket_path, is_root_prod)?;

        // Clean up stale socket file if no live server is listening.
        if socket_path.exists() {
            if UnixStream::connect(&socket_path).is_ok() {
                return Err(PipeError::AccessDenied(format!(
                    "IPC socket already in use: {}",
                    socket_path.display()
                )));
            }
            let _ = fs::remove_file(&socket_path);
        }

        let listener = UnixListener::bind(&socket_path).map_err(|e| {
            PipeError::AccessDenied(format!(
                "failed to bind unix socket {}: {e}",
                socket_path.display()
            ))
        })?;
        // Root socket uses 0666 so desktop users (UID >= 500, group `staff`) can connect;
        // actual caller authorization is enforced strictly via kernel `getpeereid` in `is_peer_authorized`.
        let sock_mode = if is_root_prod { 0o666 } else { 0o600 };
        let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(sock_mode));
        listener
            .set_nonblocking(true)
            .map_err(|e| PipeError::Win32 {
                code: e.raw_os_error().unwrap_or(0) as u32,
                context: format!("set_nonblocking on listener: {e}"),
            })?;

        let stop = Arc::new(AtomicBool::new(false));
        let active_conns = Arc::new(AtomicUsize::new(0));
        let stop_loop = stop.clone();
        let thread_socket_path = socket_path.clone();

        let accept_thread = thread::Builder::new()
            .name("cg-unix-ipc".to_string())
            .spawn(move || {
                while !stop_loop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            if stop_loop.load(Ordering::Acquire) {
                                break;
                            }
                            let _ = stream.set_nonblocking(false);
                            let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                            if prev >= MAX_PIPE_INSTANCES as usize {
                                active_conns.fetch_sub(1, Ordering::AcqRel);
                                continue;
                            }
                            let coord = coordinator.clone();
                            let stop_c = stop_loop.clone();
                            let conns_c = active_conns.clone();
                            let _ = thread::Builder::new()
                                .name("cg-unix-ipc-conn".to_string())
                                .spawn(move || {
                                    handle_client_connection(
                                        stream, coord, stop_c, server_uid, conns_c,
                                    );
                                });
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(15));
                        }
                        Err(_) => {
                            if stop_loop.load(Ordering::Acquire) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(25));
                        }
                    }
                }
                let _ = fs::remove_file(&thread_socket_path);
            })
            .map_err(|e| PipeError::Win32 {
                code: e.raw_os_error().unwrap_or(0) as u32,
                context: format!("spawn unix ipc accept thread: {e}"),
            })?;

        Ok(Self {
            pipe_name: pipe_name.to_string(),
            socket_path,
            stop,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn signal_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    pub fn shutdown(mut self) {
        self.signal_stop();
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

impl Drop for PipeServer {
    fn drop(&mut self) {
        self.signal_stop();
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

/// Persistent Unix Domain Socket IPC client mirroring `ipc_pipe::PipeClient`.
pub struct PipeClient {
    stream: UnixStream,
    call_timeout_ms: u32,
    poisoned: bool,
}

impl PipeClient {
    pub fn connect(pipe_name: &str, timeout_ms: u32) -> Result<Self, PipeError> {
        let socket_path = resolve_unix_socket_path(pipe_name, true);
        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms.max(50)));
        loop {
            match UnixStream::connect(&socket_path) {
                Ok(stream) => {
                    // Verify server identity (must be root LaunchDaemon or current user).
                    let my_uid = current_euid();
                    match peer_uid(&stream) {
                        Some(uid) if uid == 0 || uid == my_uid => {}
                        Some(other) => {
                            return Err(PipeError::AccessDenied(format!(
                                "refusing IPC server owned by unexpected UID {other}"
                            )));
                        }
                        None => {
                            return Err(PipeError::AccessDenied(
                                "failed to verify IPC server peer UID".into(),
                            ));
                        }
                    }
                    let mut client = Self {
                        stream,
                        call_timeout_ms: DEFAULT_CLIENT_TIMEOUT_MS,
                        poisoned: false,
                    };
                    client.set_call_timeout_ms(DEFAULT_CLIENT_TIMEOUT_MS);
                    return Ok(client);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    if Instant::now() >= deadline {
                        return Err(PipeError::NotFound(format!(
                            "IPC socket {} not available: {e}",
                            socket_path.display()
                        )));
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    return Err(PipeError::AccessDenied(format!(
                        "permission denied connecting to {}: {e}",
                        socket_path.display()
                    )));
                }
                Err(e) => {
                    return Err(PipeError::Win32 {
                        code: e.raw_os_error().unwrap_or(0) as u32,
                        context: format!("connect unix socket {}: {e}", socket_path.display()),
                    });
                }
            }
        }
    }

    pub fn set_call_timeout_ms(&mut self, timeout_ms: u32) {
        self.call_timeout_ms = timeout_ms.max(1);
        let dur = Duration::from_millis(u64::from(self.call_timeout_ms));
        let _ = self.stream.set_read_timeout(Some(dur));
        let _ = self.stream.set_write_timeout(Some(dur));
    }

    pub fn call(&mut self, req: &PipeRequest) -> Result<PipeResponse, PipeError> {
        if self.poisoned {
            return Err(PipeError::Disconnected);
        }
        let encoded = encode_frame(req).map_err(PipeError::Frame)?;
        if let Err(err) = write_all_stream(&mut self.stream, &encoded) {
            self.poisoned = true;
            return Err(err);
        }
        let frame = match read_frame_from_stream(&mut self.stream, MAX_FRAME_BYTES) {
            Ok(f) => f,
            Err(err) => {
                self.poisoned = true;
                return Err(err);
            }
        };
        let resp = decode_frame::<PipeResponse>(&frame).map_err(|e| {
            self.poisoned = true;
            PipeError::Frame(e)
        })?;
        Ok(resp)
    }
}

/// Convenience one-shot request helper mirroring `ipc_pipe::send_request`.
pub fn send_request(
    pipe_name: &str,
    req: &PipeRequest,
    timeout_ms: u32,
) -> Result<PipeResponse, PipeError> {
    let mut client = PipeClient::connect(pipe_name, timeout_ms)?;
    client.set_call_timeout_ms(timeout_ms);
    client.call(req)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coordinator::{
        start_coordinator, ActorControl, CoordinatorActor, CoordinatorContext, CoordinatorEvent,
    };
    use crate::protocol::{Config, GuardSnapshot, Lifecycle, ProtectionState};

    struct MockUnixActor {
        state: GuardSnapshot,
    }

    impl CoordinatorActor for MockUnixActor {
        fn on_event(
            &mut self,
            event: CoordinatorEvent,
            ctx: &CoordinatorContext<'_>,
        ) -> ActorControl {
            match event {
                CoordinatorEvent::Pipe { req, reply } => {
                    let resp = match req {
                        PipeRequest::GetSnapshot => PipeResponse::Snapshot {
                            snapshot: Box::new(self.state.clone()),
                        },
                        PipeRequest::RecheckNow { target_id }
                            if target_id.as_deref() == Some("slow") =>
                        {
                            thread::sleep(Duration::from_millis(250));
                            PipeResponse::Ack {
                                receipt: None,
                                snapshot: Some(Box::new(self.state.clone())),
                            }
                        }
                        PipeRequest::SaveConfig { config } => {
                            self.state.config = config;
                            self.state.cfg_rev += 1;
                            ctx.snapshot.replace(self.state.clone());
                            PipeResponse::Ack {
                                receipt: None,
                                snapshot: Some(Box::new(self.state.clone())),
                            }
                        }
                        _ => PipeResponse::Ack {
                            receipt: None,
                            snapshot: Some(Box::new(self.state.clone())),
                        },
                    };
                    let _ = reply.send(resp);
                    ActorControl::Continue
                }
                CoordinatorEvent::Shutdown => ActorControl::Stop,
                _ => ActorControl::Continue,
            }
        }
    }

    fn unique_pipe(tag: &str) -> String {
        format!(
            r"\\.\pipe\ClaudeGuardMacTest_{tag}_{}_{}",
            std::process::id(),
            crate::protocol::now_unix_millis()
        )
    }

    #[test]
    fn unix_socket_roundtrip_timeout_oversized_and_peer_auth() {
        assert!(is_peer_authorized(501, 501));
        assert!(is_peer_authorized(501, 0));
        assert!(!is_peer_authorized(501, 502));
        assert!(is_peer_authorized(0, 501));
        assert!(!is_peer_authorized(0, 200));
        assert!(is_mutating_peer_authorized(0, 0, None));
        assert!(is_mutating_peer_authorized(0, 501, Some(501)));
        assert!(!is_mutating_peer_authorized(0, 502, Some(501)));
        assert!(!is_mutating_peer_authorized(0, 501, None));
        assert!(is_mutating_peer_authorized(501, 501, None));

        let initial = GuardSnapshot {
            lifecycle: Lifecycle::Armed,
            protection: ProtectionState::Monitoring,
            ..Default::default()
        };
        let coord = start_coordinator(initial.clone(), Box::new(MockUnixActor { state: initial }));
        let pipe = unique_pipe("rt");
        let server = PipeServer::start(&pipe, coord.clone()).expect("start unix PipeServer");

        // 1) Normal roundtrip + config persistence in memory
        let mut client = PipeClient::connect(&pipe, 1000).expect("connect");
        let snap = client.call(&PipeRequest::GetSnapshot).expect("snapshot");
        assert!(matches!(snap, PipeResponse::Snapshot { .. }));

        let saved = client
            .call(&PipeRequest::SaveConfig {
                config: Config {
                    interval_secs: 42,
                    ..Default::default()
                },
            })
            .expect("save config");
        assert!(matches!(saved, PipeResponse::Ack { .. }));
        assert_eq!(coord.snapshot().config.interval_secs, 42);

        // 2) Timeout poisons stream cleanly
        let mut slow = PipeClient::connect(&pipe, 1000).expect("connect slow");
        slow.set_call_timeout_ms(60);
        let err = slow
            .call(&PipeRequest::RecheckNow {
                target_id: Some("slow".into()),
            })
            .expect_err("must timeout");
        assert!(matches!(err, PipeError::BusyTimeout(_)));
        slow.set_call_timeout_ms(1000);
        assert!(matches!(
            slow.call(&PipeRequest::GetSnapshot),
            Err(PipeError::Disconnected)
        ));

        // 3) Oversized request rejected, server remains healthy
        let mut bad = PipeClient::connect(&pipe, 1000).expect("connect bad");
        let big = Config {
            proxy_host: "x".repeat(MAX_REQUEST_FRAME_BYTES + 2048),
            ..Default::default()
        };
        let _ = bad.call(&PipeRequest::SaveConfig { config: big });
        drop(bad);

        let still_ok = send_request(&pipe, &PipeRequest::GetSnapshot, 1000).expect("server ok");
        assert!(matches!(still_ok, PipeResponse::Snapshot { .. }));

        server.shutdown();
        coord.shutdown();
    }

    #[test]
    fn missing_socket_reports_not_found() {
        let missing = unique_pipe("missing");
        let err = PipeClient::connect(&missing, 80).err().expect("must fail");
        assert!(err.is_not_found(), "expected NotFound, got {err}");
    }
}
