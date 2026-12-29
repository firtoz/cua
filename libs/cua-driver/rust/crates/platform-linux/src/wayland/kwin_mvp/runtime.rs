// SPDX-License-Identifier: MIT

//! Which desktop session the KWin route serves: how it is selected, reached
//! and proven. Nothing else in this module knows about session profiles.
use super::{proxy, state, Value};
use crate::wayland::main_session;
use std::{os::unix::fs::FileTypeExt, path::PathBuf, time::Duration};

fn selected_route(profile: &str, nested: bool) -> bool {
    match profile {
        // Selecting a route grants no authority. This must remain true after
        // revocation so dispatch cannot reach generic Linux input.
        "main-v1" | "main-input-v1" => true,
        "" => nested,
        _ => false,
    }
}
pub fn enabled() -> bool {
    let profile = match std::env::var("CUA_KWIN_SESSION_PROFILE") {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => String::new(),
        Err(_) => return false,
    };
    let nested = std::env::var("CUA_KWIN_MVP_NESTED").as_deref() == Ok("1")
        && std::env::var("WAYLAND_DISPLAY").as_deref() == Ok("cua-nested");
    selected_route(&profile, nested)
}

/// Mandatory per-call gate for the task-controlled main profile. A failed
/// selection never falls through to X11, portals or generic Linux injection.
pub(crate) async fn validate_main_runtime() -> anyhow::Result<()> {
    anyhow::ensure!(
        main_session::profile_policy().is_some(),
        "explicit main profile required"
    );
    drop(tokio::time::timeout(main_session::attestation_timeout(), selected()).await??);
    Ok(())
}

/// The bus that carries the compositor effect.
pub(super) async fn connection() -> anyhow::Result<zbus::Connection> {
    main_session::effect_connection().await
}

/// The effect's bus name must belong to this session's compositor.
pub(super) async fn check_owner(bus: &zbus::Proxy<'_>, owner: &str) -> anyhow::Result<()> {
    if std::env::var_os("CUA_SYSTEMD_CONTROL_BUS").is_some() {
        let desktop = zbus::Connection::session().await?;
        let desktop_bus = zbus::Proxy::new(
            &desktop,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
        )
        .await?;
        let kwin: u32 = desktop_bus
            .call("GetConnectionUnixProcessID", &("org.kde.KWin",))
            .await?;
        let effect: u32 = bus.call("GetConnectionUnixProcessID", &(owner,)).await?;
        anyhow::ensure!(
            kwin > 1 && effect == kwin,
            "MVP service is not owned by this session's KWin"
        );
    } else {
        let kwin: String = bus.call("GetNameOwner", &("org.kde.KWin",)).await?;
        anyhow::ensure!(
            owner == kwin,
            "MVP service is not owned by this session's KWin"
        );
    }
    Ok(())
}

/// The effect must report the profile this process was started for.
pub(super) fn check_state(state: &Value) -> anyhow::Result<()> {
    if let Some((profile, input)) = main_session::profile_policy() {
        anyhow::ensure!(
            state["session_profile"] == profile && state["input_policy"] == input,
            "main profile attestation unavailable"
        );
    }
    Ok(())
}

/// The program KWin lets take window screenshots.
pub(super) fn capture_helper() -> anyhow::Result<PathBuf> {
    if main_session::profile_policy().is_some() {
        return main_session::capture_helper();
    }
    Ok(PathBuf::from(std::env::var("CUA_ROOT")?).join("builds/mvp/bin/cua-capture"))
}

/// How results name the selected desktop, and its backend.
pub(super) fn labels() -> (&'static str, &'static str) {
    if main_session::profile_policy().is_some() {
        ("main", "kwin_main")
    } else {
        ("nested", "kwin_nested")
    }
}

/// The effect's bus, once the whole selected desktop is proven.
pub(super) async fn attested() -> anyhow::Result<zbus::Connection> {
    Ok(selected().await?.0)
}

/// Proves that the selected socket, buses and compositor belong together.
pub(super) async fn selected() -> anyhow::Result<(zbus::Connection, PathBuf, String)> {
    anyhow::ensure!(enabled(), "explicit cua-nested runtime selection required");
    if main_session::profile_policy().is_some() {
        return main_session::selected_runtime().await;
    }
    let runtime = PathBuf::from(std::env::var("XDG_RUNTIME_DIR")?);
    anyhow::ensure!(runtime.is_absolute(), "runtime directory must be absolute");
    let socket = runtime.join("cua-nested");
    anyhow::ensure!(
        std::fs::metadata(&socket)?.file_type().is_socket(),
        "selected Wayland socket missing"
    );
    let address = std::env::var("DBUS_SESSION_BUS_ADDRESS")?;
    anyhow::ensure!(!address.is_empty(), "selected session bus missing");
    let conn = zbus::Connection::session().await?;
    let p = proxy(&conn).await?;
    state(&p).await?;
    let bus = zbus::Proxy::new(
        &conn,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
    )
    .await?;
    let pid: u32 = bus
        .call("GetConnectionUnixProcessID", &("org.kde.KWin",))
        .await?;
    let argv = std::fs::read(format!("/proc/{pid}/cmdline"))?;
    anyhow::ensure!(
        argv.split(|b| *b == 0)
            .collect::<Vec<_>>()
            .windows(2)
            .any(|pair| pair[0] == b"--socket" && pair[1] == b"cua-nested"),
        "bus owner is not the selected disposable compositor"
    );
    let env = std::fs::read(format!("/proc/{pid}/environ"))?;
    for (key, expected) in [
        ("XDG_RUNTIME_DIR", runtime.to_string_lossy().to_string()),
        ("DBUS_SESSION_BUS_ADDRESS", address.clone()),
    ] {
        let entry = format!("{key}={expected}");
        anyhow::ensure!(
            env.split(|b| *b == 0).any(|v| v == entry.as_bytes()),
            "compositor {key} differs from selected runtime"
        );
    }
    use std::os::fd::AsRawFd;
    let stream = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    stream.connect_timeout(&socket2::SockAddr::unix(socket)?, Duration::from_secs(1))?;
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of_val(&cred) as libc::socklen_t;
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut _,
            &mut size,
        )
    };
    anyhow::ensure!(
        status == 0 && cred.pid == pid as i32,
        "selected socket does not belong to selected compositor"
    );
    Ok((conn, runtime, address))
}

#[cfg(test)]
mod main_input_route_tests {
    use super::selected_route;
    #[test]
    fn revoked_or_mixed_input_selection_cannot_choose_generic_input() {
        for nested in [false, true] {
            assert!(selected_route("main-input-v1", nested));
            assert!(selected_route("main-v1", nested));
            assert!(!selected_route("foreign", nested));
        }
        assert!(selected_route("", true));
        assert!(!selected_route("", false));
    }
}
