use serde::Serialize;
use std::sync::Mutex;
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_shell::process::{CommandChild, CommandEvent};
use tauri_plugin_shell::ShellExt;

// ============================================================
// State -- holds the running detector process so we can stop it
// ============================================================
struct DetectorState {
    child: Mutex<Option<CommandChild>>,
}

// ============================================================
// Event payload sent to the frontend for every line of output
// ============================================================
#[derive(Clone, Serialize)]
struct LogLine {
    stream: String, // "stdout" | "stderr" | "system"
    line: String,
}

// ============================================================
// Command: start the detector
// ============================================================
#[tauri::command]
async fn start_detector(
    app: AppHandle,
    state: State<'_, DetectorState>,
    interface: String,
    script_path: String,
    python_path: String,
    password: String,
) -> Result<(), String> {
    // Refuse to start a second instance
    if state.child.lock().unwrap().is_some() {
        return Err("Detector is already running".into());
    }

    // Spawn: sudo -S -k <python> <script> -i <iface> --json
        let (mut rx, mut child) = app        .shell()
        .command("sudo")
        .args([
            "-S",
            "-k",
            &python_path,
            &script_path,
            "-i",
            &interface,
            "--json",
        ])
        .spawn()
        .map_err(|e| format!("Failed to spawn detector: {e}"))?;

    // Feed sudo the password via stdin (sudo -S reads it)
    let pw = format!("{password}\n");
    child
        .write(pw.as_bytes())
        .map_err(|e| format!("Failed to write password to sudo: {e}"))?;

    // Park the child handle in shared state so stop_detector can kill it
    *state.child.lock().unwrap() = Some(child);

    // Background task: forward every stdout/stderr line to the frontend
    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        while let Some(event) = rx.recv().await {
            match event {
                CommandEvent::Stdout(bytes) => {
                    if let Ok(text) = String::from_utf8(bytes) {
                        for line in text.lines() {
                            let _ = app_handle.emit(
                                "detector-log",
                                LogLine {
                                    stream: "stdout".into(),
                                    line: line.to_string(),
                                },
                            );
                        }
                    }
                }
                CommandEvent::Stderr(bytes) => {
                    if let Ok(text) = String::from_utf8(bytes) {
                        for line in text.lines() {
                            let _ = app_handle.emit(
                                "detector-log",
                                LogLine {
                                    stream: "stderr".into(),
                                    line: line.to_string(),
                                },
                            );
                        }
                    }
                }
                CommandEvent::Error(err) => {
                    let _ = app_handle.emit(
                        "detector-log",
                        LogLine {
                            stream: "system".into(),
                            line: format!("Error: {err}"),
                        },
                    );
                }
                CommandEvent::Terminated(payload) => {
                    let _ = app_handle.emit(
                        "detector-log",
                        LogLine {
                            stream: "system".into(),
                            line: format!("Detector exited (code: {:?})", payload.code),
                        },
                    );
                    // Clear state so a future Start works
                    if let Some(state) = app_handle.try_state::<DetectorState>() {
                        *state.child.lock().unwrap() = None;
                    }
                    let _ = app_handle.emit("detector-stopped", ());
                    break;
                }
                _ => {}
            }
        }
    });

    Ok(())
}

// ============================================================
// Command: stop the detector
// ============================================================
#[tauri::command]
fn stop_detector(state: State<'_, DetectorState>) -> Result<(), String> {
    let mut guard = state.child.lock().unwrap();
    if let Some(child) = guard.take() {
        child.kill().map_err(|e| format!("Failed to kill: {e}"))?;
        Ok(())
    } else {
        Err("Detector is not running".into())
    }
}

// ============================================================
// Command: query running state
// ============================================================
#[tauri::command]
fn is_running(state: State<'_, DetectorState>) -> bool {
    state.child.lock().unwrap().is_some()
}

// ============================================================
// App entry point
// ============================================================
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .manage(DetectorState {
            child: Mutex::new(None),
        })
        .invoke_handler(tauri::generate_handler![
            start_detector,
            stop_detector,
            is_running,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}