//! BULWARK desktop shell.
//!
//! Tauri owns a native window; the real application is the Python FastAPI
//! server. On startup the shell spawns the frozen `bulwark` binary as a
//! sidecar, waits for its `/health` endpoint, then navigates the window
//! from the splash screen to `http://127.0.0.1:7331`.
//!
//! Sidecar lifetime: the shell passes its own PID to the sidecar via
//! `BULWARK_PARENT_PID`; the backend's watchdog (parent_watchdog.py)
//! exits the worker once the shell is gone, however the shell dies. As a
//! fast path we also kill the sidecar handle on a normal window close.
//! (The handle is the PyInstaller bootloader — its worker child is what
//! the watchdog reaps.)

use std::sync::Mutex;
use std::time::Duration;

use tauri::{Manager, RunEvent};
use tauri_plugin_shell::process::{CommandChild, CommandEvent};
use tauri_plugin_shell::ShellExt;

/// Where the bundled backend listens. Fixed — the shell owns the process,
/// so there is no port for the operator to configure.
const SERVER_HOST: &str = "127.0.0.1";
const SERVER_PORT: u16 = 7331;

/// Holds the sidecar handle so it can be killed on exit.
struct Backend(Mutex<Option<CommandChild>>);

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // WebKitGTK's DMABUF renderer fails to allocate GBM buffers on many Linux
    // GPU / driver / compositor combinations, leaving the webview a blank
    // white window. Disabling it forces the reliable path. Must be set before
    // the webview's web process starts.
    #[cfg(target_os = "linux")]
    std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");

    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .manage(Backend(Mutex::new(None)))
        .setup(|app| {
            if cfg!(debug_assertions) {
                app.handle().plugin(
                    tauri_plugin_log::Builder::default()
                        .level(log::LevelFilter::Info)
                        .build(),
                )?;
            }
            spawn_backend(app.handle())?;
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building the BULWARK desktop shell")
        .run(|app_handle, event| {
            if let RunEvent::Exit = event {
                kill_backend(app_handle);
            }
        });
}

/// Spawn the frozen `hellhound` backend as a sidecar, drain its output
/// into the log, and kick off the readiness poll.
fn spawn_backend(app: &tauri::AppHandle) -> Result<(), Box<dyn std::error::Error>> {
    let (mut rx, child) = app
        .shell()
        .sidecar("hellhound")?
        // The watchdog uses this to shut the backend down if the shell dies.
        .env("BULWARK_PARENT_PID", std::process::id().to_string())
        .args([
            "run",
            "--no-browser",
            "--host",
            SERVER_HOST,
            "--port",
            &SERVER_PORT.to_string(),
        ])
        .spawn()?;

    app.state::<Backend>()
        .0
        .lock()
        .expect("backend mutex poisoned")
        .replace(child);

    // Drain the sidecar's output so its pipes never fill, surfacing it in
    // our own log for debugging.
    tauri::async_runtime::spawn(async move {
        while let Some(event) = rx.recv().await {
            match event {
                CommandEvent::Stdout(line) | CommandEvent::Stderr(line) => {
                    log::info!("[backend] {}", String::from_utf8_lossy(&line).trim_end());
                }
                CommandEvent::Error(err) => log::error!("[backend] {err}"),
                CommandEvent::Terminated(payload) => {
                    log::warn!("[backend] terminated: {payload:?}");
                }
                _ => {}
            }
        }
    });

    let handle = app.clone();
    std::thread::spawn(move || wait_for_health_then_navigate(&handle));
    Ok(())
}

/// Poll `/health` for up to ~60s; on success, navigate the main window
/// from the splash screen to the live app.
fn wait_for_health_then_navigate(app: &tauri::AppHandle) {
    let base = format!("http://{SERVER_HOST}:{SERVER_PORT}");
    let health = format!("{base}/health");
    for _ in 0..120 {
        if ureq::get(&health).call().is_ok() {
            match base.parse() {
                Ok(url) => {
                    if let Some(window) = app.get_webview_window("main") {
                        if let Err(e) = window.navigate(url) {
                            log::error!("navigate to backend failed: {e}");
                        }
                    }
                }
                Err(e) => log::error!("bad backend url '{base}': {e}"),
            }
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    log::error!("backend did not become healthy within the timeout");
}

/// Kill the sidecar handle (the PyInstaller bootloader) if still running.
fn kill_backend(app: &tauri::AppHandle) {
    if let Some(child) = app
        .state::<Backend>()
        .0
        .lock()
        .expect("backend mutex poisoned")
        .take()
    {
        let _ = child.kill();
    }
}
