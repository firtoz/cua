// SPDX-License-Identifier: MIT

//! Opens KWrite in the admitted main session with native focus protection.
use super::{launch_gate, proxy, runtime, state};
use crate::wayland::main_session;
use cua_driver_core::{
    window_control::{Answer, Refusal},
    wire::ToolDef,
};
use serde_json::{json, Value};
use std::{process::Stdio, time::Duration};

fn failure(code: &str, detail: impl std::fmt::Display) -> Result<Answer, Refusal> {
    Err(Refusal::reported(
        format!("{code}: {detail}"),
        json!({
            "code":code,"backend":"kwin_main","running":null,"windows":[],"detail":detail.to_string()
        }),
    ))
}

/// Open an untitled KWrite window without giving it focus or input control.
pub fn open_app_definition() -> ToolDef {
    ToolDef {
            name: "open_app".into(),
            description: "Open an untitled KWrite window in the admitted main KDE input session with native focus protection. Grants no input control.".into(),
            input_schema: json!({"type":"object","required":["app"],"additionalProperties":false,"properties":{"app":{"const":"kwrite","type":"string"}}}),
            read_only: false, destructive: false, idempotent: false, open_world: false,
        }
}

/// Waits for the child on its own thread, so a cancelled call still reaps it.
fn reap(
    child: launch_gate::GuardedChild<launch_gate::NativeLaunchLease>,
) -> (
    u32,
    tokio::sync::oneshot::Receiver<std::io::Result<std::process::ExitStatus>>,
) {
    let pid = child.id();
    let (send_exit, exit) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut child = child;
        let _ = send_exit.send(child.wait());
    });
    (pid, exit)
}

pub async fn open_app(args: Value) -> Result<Answer, Refusal> {
    if args["app"] != "kwrite"
        || main_session::profile_policy() != Some(("main-input-v1", "task-controlled"))
    {
        return failure(
            "kwin_launch_app_unavailable",
            "Open App requires the admitted main input profile and the KWrite app ID",
        );
    }
    let selected =
        tokio::time::timeout(main_session::attestation_timeout(), runtime::selected()).await;
    let (conn, runtime, address) = match selected {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return failure("kwin_launch_runtime_invalid", e),
        Err(e) => return failure("kwin_launch_runtime_invalid", e),
    };
    let program = match main_session::kwrite_launch_path(&runtime) {
        Ok(path) => path,
        Err(error) => return failure("kwin_launch_app_unavailable", error),
    };
    let display = match std::env::var("WAYLAND_DISPLAY") {
        Ok(display) => display,
        Err(error) => return failure("kwin_launch_runtime_invalid", error),
    };
    // Spawn the resolved executable, not an alias that could later change.
    let executable = match std::fs::canonicalize(program) {
        Ok(path) if program.starts_with('/') => path,
        _ => {
            return failure(
                "kwin_launch_invalid",
                "Guarded launch requires an absolute executable path",
            )
        }
    };
    let mut command = std::process::Command::new(&executable);
    // KWrite can outlive its connection. Keep the desktop environment, but
    // never pass the driver's control settings or per-connection directories.
    command
        .env_clear()
        .envs(std::env::vars_os().filter(|(key, _)| !key.as_encoded_bytes().starts_with(b"CUA_")))
        .env("XDG_RUNTIME_DIR", runtime)
        .env("DBUS_SESSION_BUS_ADDRESS", address)
        .env("WAYLAND_DISPLAY", display)
        .env("QT_QPA_PLATFORM", "wayland")
        .env("GDK_BACKEND", "wayland")
        .env("QT_LINUX_ACCESSIBILITY_ALWAYS_ON", "1")
        .env("ACCESSIBILITY_ENABLED", "1")
        .env("NO_AT_BRIDGE", "0")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_SOCKET")
        .env_remove("SESSION_MANAGER")
        // Drop ambient activation tokens; the guard decides focus.
        .env_remove("XDG_ACTIVATION_TOKEN")
        .env_remove("DESKTOP_STARTUP_ID")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Register the exact child before it runs the program. A failure must not
    // launch an unguarded process.
    let executable = executable.to_string_lossy().into_owned();
    let (pid, mut exit) = match tokio::task::spawn_blocking(move || {
        launch_gate::spawn_with_guard(command, |pid| {
            launch_gate::register_application_guard(pid, executable)
        })
        // Transfer the lease before returning across the cancellation point.
        .map(reap)
    })
    .await
    {
        Ok(Ok(reaper)) => reaper,
        Ok(Err(e)) => return failure("kwin_launch_focus_unavailable", e),
        Err(e) => return failure("kwin_launch_focus_unavailable", e),
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let result = loop {
        match exit.try_recv() {
            Ok(Ok(status)) => break failure("kwin_launch_startup_failed", format!("launcher pid {pid} exited {status} before a native window mapped; activation handoff is unsupported")),
            Ok(Err(e)) => break failure("kwin_launch_startup_failed", e),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed) => break failure("kwin_launch_observation_failed", "child exit monitor unavailable"),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
        }
        let (windows, active) = match tokio::time::timeout(Duration::from_secs(2), async {
            let p = proxy(&conn).await?;
            let s = state(&p).await?;
            let windows = s["windows"]
                .as_array()
                .ok_or_else(|| anyhow::anyhow!("missing native inventory"))?
                .iter()
                .filter(|w| w["pid"] == pid && w["native"] == true)
                .cloned()
                .collect::<Vec<_>>();
            Ok::<_, anyhow::Error>((windows, s["active"].clone()))
        })
        .await
        {
            Ok(Ok(v)) => v,
            _ => {
                break failure(
                    "kwin_launch_observation_failed",
                    format!("could not observe launched pid {pid}"),
                )
            }
        };
        if !windows.is_empty() {
            if windows
                .iter()
                .any(|w| w["launch_focus_inhibited"] != true || w["id"] == active)
            {
                break failure(
                    "kwin_launch_focus_unverified",
                    format!("Guarded window for pid {pid} did not prove focus inhibition"),
                );
            }
            let public: Vec<Value> = windows.iter().map(|w| json!({"pid":pid,"window_id":w["token"],"app_name":w["app"],"title":w["title"]})).collect();
            break Ok(Answer::new(format!("Launched {program} (pid {pid}); native window observed in the selected desktop."),
                json!({"pid":pid,"launcher_pid":pid,"name":program,"bundle_id":null,"running":true,"active":windows.iter().any(|w| w["id"] == active),"windows":public,"backend":"kwin_main","focus_guard_verified":true,"survive_disconnect":true})));
        }
        if tokio::time::Instant::now() >= deadline {
            break failure(
                "kwin_launch_window_timeout",
                format!("pid {pid} still running, but no native window observed within 15 seconds"),
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    result
}
