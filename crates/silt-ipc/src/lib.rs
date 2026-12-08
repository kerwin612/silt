//! Single-instance guard and Windows Named Pipe JSON-RPC local IPC for Silt.

use silt_core::GuardianEngine;
use silt_protocol::{IpcPayload, IpcRequest, IpcResponse};
use thiserror::Error;
use tokio::sync::broadcast;
use tracing::{debug, warn};

pub const PIPE_NAME: &str = r"\\.\pipe\silt-daemon-v1";
pub const MUTEX_NAME: &str = r"Local\SiltDiskGuardianSingleInstanceV1";

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("daemon not running: {0}")]
    NotRunning(String),
    #[error("IPC unsupported on this platform")]
    Unsupported,
}

#[derive(Debug, Clone)]
pub enum IpcSignal {
    FocusUi,
    StatusUpdated,
    Shutdown,
}

/// Process-lifetime single-instance guard.
pub struct SingleInstanceGuard {
    #[cfg(target_os = "windows")]
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(target_os = "windows")]
unsafe impl Send for SingleInstanceGuard {}
#[cfg(target_os = "windows")]
unsafe impl Sync for SingleInstanceGuard {}

impl SingleInstanceGuard {
    /// Attempt to acquire the global single-instance lock.
    /// Returns `Ok(Some(guard))` if this process is the primary daemon,
    /// or `Ok(None)` if another instance already holds it.
    pub fn try_acquire() -> Result<Option<Self>, IpcError> {
        #[cfg(target_os = "windows")]
        {
            use std::ffi::OsStr;
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError};
            use windows_sys::Win32::System::Threading::CreateMutexW;

            let wide: Vec<u16> = OsStr::new(MUTEX_NAME)
                .encode_wide()
                .chain(Some(0))
                .collect();
            let handle = unsafe { CreateMutexW(std::ptr::null(), 0, wide.as_ptr()) };
            if handle.is_null() {
                return Err(IpcError::Io(std::io::Error::last_os_error()));
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_ALREADY_EXISTS {
                unsafe {
                    CloseHandle(handle);
                }
                return Ok(None);
            }
            Ok(Some(Self { handle }))
        }
        #[cfg(not(target_os = "windows"))]
        {
            Ok(Some(Self {}))
        }
    }
}

#[cfg(target_os = "windows")]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

/// Dispatch an incoming RPC request against `GuardianEngine`.
pub async fn handle_request(
    engine: &GuardianEngine,
    signals: &broadcast::Sender<IpcSignal>,
    req: IpcRequest,
) -> IpcResponse {
    match req {
        IpcRequest::Ping => IpcResponse::Ok {
            payload: Box::new(IpcPayload::Pong {
                version: env!("CARGO_PKG_VERSION").to_string(),
            }),
        },
        IpcRequest::FocusUi => {
            let _ = signals.send(IpcSignal::FocusUi);
            IpcResponse::Ok {
                payload: Box::new(IpcPayload::Ack),
            }
        }
        IpcRequest::Shutdown => {
            let _ = signals.send(IpcSignal::Shutdown);
            IpcResponse::Ok {
                payload: Box::new(IpcPayload::Ack),
            }
        }
        IpcRequest::GetStatus => {
            let eng = engine.clone();
            match tokio::task::spawn_blocking(move || eng.current_status()).await {
                Ok(Ok(status)) => IpcResponse::Ok {
                    payload: Box::new(IpcPayload::Status(Box::new(status))),
                },
                Ok(Err(e)) => IpcResponse::Err {
                    message: e.to_string(),
                },
                Err(e) => IpcResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        IpcRequest::RefreshSnapshot => {
            let eng = engine.clone();
            match tokio::task::spawn_blocking(move || eng.refresh_snapshot(false)).await {
                Ok(Ok(snap)) => {
                    let _ = signals.send(IpcSignal::StatusUpdated);
                    IpcResponse::Ok {
                        payload: Box::new(IpcPayload::Snapshot(Box::new(snap))),
                    }
                }
                Ok(Err(e)) => IpcResponse::Err {
                    message: e.to_string(),
                },
                Err(e) => IpcResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        IpcRequest::GetDiff { window_mins } => {
            let eng = engine.clone();
            match tokio::task::spawn_blocking(move || eng.compute_diff(window_mins)).await {
                Ok(Ok(diff)) => IpcResponse::Ok {
                    payload: Box::new(IpcPayload::Diff(diff)),
                },
                Ok(Err(e)) => IpcResponse::Err {
                    message: e.to_string(),
                },
                Err(e) => IpcResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        IpcRequest::Scan { distro } => {
            let eng = engine.clone();
            match tokio::task::spawn_blocking(move || eng.scan(distro.as_deref())).await {
                Ok(Ok(report)) => {
                    let _ = signals.send(IpcSignal::StatusUpdated);
                    IpcResponse::Ok {
                        payload: Box::new(IpcPayload::Scan(report)),
                    }
                }
                Ok(Err(e)) => IpcResponse::Err {
                    message: e.to_string(),
                },
                Err(e) => IpcResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        IpcRequest::CleanSafe {
            distro,
            dry_run,
            finding_ids,
            allow_review_ids,
        } => {
            let eng = engine.clone();
            match tokio::task::spawn_blocking(move || {
                eng.execute_clean(
                    distro.as_deref(),
                    dry_run,
                    finding_ids.as_deref(),
                    &allow_review_ids,
                )
            })
            .await
            {
                Ok(Ok(res)) => {
                    let _ = signals.send(IpcSignal::StatusUpdated);
                    IpcResponse::Ok {
                        payload: Box::new(IpcPayload::Clean(res)),
                    }
                }
                Ok(Err(e)) => IpcResponse::Err {
                    message: e.to_string(),
                },
                Err(e) => IpcResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        IpcRequest::CheckIdleGate { distro } => {
            let eng = engine.clone();
            match tokio::task::spawn_blocking(move || eng.check_idle_gate(&distro)).await {
                Ok(Ok(gate)) => IpcResponse::Ok {
                    payload: Box::new(IpcPayload::IdleGate(gate)),
                },
                Ok(Err(e)) => IpcResponse::Err {
                    message: e.to_string(),
                },
                Err(e) => IpcResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        IpcRequest::Compact {
            distro,
            when_idle,
            force,
        } => {
            let eng = engine.clone();
            match tokio::task::spawn_blocking(move || eng.compact_distro(&distro, when_idle, force))
                .await
            {
                Ok(Ok(job)) => {
                    let _ = signals.send(IpcSignal::StatusUpdated);
                    IpcResponse::Ok {
                        payload: Box::new(IpcPayload::ReclaimJob(job)),
                    }
                }
                Ok(Err(e)) => IpcResponse::Err {
                    message: e.to_string(),
                },
                Err(e) => IpcResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        IpcRequest::Doctor => {
            let eng = engine.clone();
            match tokio::task::spawn_blocking(move || eng.run_doctor()).await {
                Ok(report) => IpcResponse::Ok {
                    payload: Box::new(IpcPayload::Doctor(report)),
                },
                Err(e) => IpcResponse::Err {
                    message: e.to_string(),
                },
            }
        }
    }
}

/// Spawn the background Windows Named Pipe RPC server loop.
#[cfg(target_os = "windows")]
pub fn spawn_ipc_server(
    engine: GuardianEngine,
    signals: broadcast::Sender<IpcSignal>,
) -> tokio::task::JoinHandle<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::windows::named_pipe::ServerOptions;

    tokio::spawn(async move {
        let mut first = true;
        loop {
            let server = match ServerOptions::new()
                .first_pipe_instance(first)
                .create(PIPE_NAME)
            {
                Ok(s) => {
                    first = false;
                    s
                }
                Err(err) => {
                    // If a lingering handle prevented first_pipe_instance(true), fall back cleanly.
                    first = false;
                    warn!("failed to create named pipe instance: {err}");
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    continue;
                }
            };

            if let Err(err) = server.connect().await {
                debug!("pipe client connect error: {err}");
                continue;
            }

            let eng = engine.clone();
            let sig = signals.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(server);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_ok() && !line.trim().is_empty() {
                    let resp = match serde_json::from_str::<IpcRequest>(line.trim()) {
                        Ok(req) => handle_request(&eng, &sig, req).await,
                        Err(err) => IpcResponse::Err {
                            message: format!("invalid IPC request: {err}"),
                        },
                    };
                    if let Ok(mut raw) = serde_json::to_string(&resp) {
                        raw.push('\n');
                        let mut pipe = reader.into_inner();
                        let _ = pipe.write_all(raw.as_bytes()).await;
                        let _ = pipe.flush().await;
                    }
                }
            });
        }
    })
}

#[cfg(not(target_os = "windows"))]
pub fn spawn_ipc_server(
    _engine: GuardianEngine,
    _signals: broadcast::Sender<IpcSignal>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async {})
}

/// Send a single RPC request to a running Silt daemon over Named Pipe
/// (with automatic retry on `ERROR_PIPE_BUSY`).
#[cfg(target_os = "windows")]
pub async fn send_request(req: &IpcRequest) -> Result<IpcResponse, IpcError> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::windows::named_pipe::ClientOptions;

    const ERROR_PIPE_BUSY: i32 = 231;
    let client = {
        let mut attempts = 0;
        loop {
            match ClientOptions::new().open(PIPE_NAME) {
                Ok(c) => break c,
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < 15 => {
                    attempts += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                }
                Err(e) => return Err(IpcError::NotRunning(e.to_string())),
            }
        }
    };

    let mut payload = serde_json::to_string(req)?;
    payload.push('\n');
    let mut reader = BufReader::new(client);
    reader.get_mut().write_all(payload.as_bytes()).await?;
    reader.get_mut().flush().await?;

    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).await?;
    let resp: IpcResponse = serde_json::from_str(resp_line.trim())?;
    Ok(resp)
}

#[cfg(not(target_os = "windows"))]
pub async fn send_request(_req: &IpcRequest) -> Result<IpcResponse, IpcError> {
    Err(IpcError::Unsupported)
}

/// Grant foreground window activation permission to an already-running Silt instance
/// before sending `IpcRequest::FocusUi` so Windows brings its window to the front.
pub fn allow_existing_instance_foreground() {
    #[cfg(target_os = "windows")]
    unsafe {
        use windows_sys::Win32::UI::WindowsAndMessaging::{ASFW_ANY, AllowSetForegroundWindow};
        let _ = AllowSetForegroundWindow(ASFW_ANY);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_focus_request_roundtrips_json() {
        let raw = serde_json::to_string(&IpcRequest::FocusUi).expect("serialize");
        let parsed: IpcRequest = serde_json::from_str(&raw).expect("deserialize");
        assert!(matches!(parsed, IpcRequest::FocusUi));
    }
}
