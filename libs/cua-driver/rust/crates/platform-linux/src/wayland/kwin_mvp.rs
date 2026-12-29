// SPDX-License-Identifier: MIT

//! Opt-in local KWin feasibility adapter. Not production KDE support.
//! Uses the real registry's click admission, then an exact-target compositor
//! operation. Direct semantic writes dispatch at native authorization; no primary-seat fallback.
mod capture;
mod contexts;
mod control;
mod dubins;
mod input;
mod launch;
mod launch_gate;
mod motion;
mod runtime;
mod window_actions;
use crate::x11::WindowInfo;
pub use capture::*;
pub use control::Controls;
pub(crate) use input::{click, drag, hover, key, scroll, set_value, type_text, unavailable};
pub use launch::{open_app, open_app_definition};
pub use runtime::enabled;
pub(crate) use runtime::validate_main_runtime;
use serde_json::{json, Value};
pub use window_actions::list_window_records;

pub(super) async fn proxy(conn: &zbus::Connection) -> anyhow::Result<zbus::Proxy<'_>> {
    proxy_at(conn, "/org/cua/KWinMvp").await
}
async fn proxy_at<'a>(
    conn: &'a zbus::Connection,
    endpoint: &str,
) -> anyhow::Result<zbus::Proxy<'a>> {
    anyhow::ensure!(
        matches!(endpoint, "/org/cua/KWinMvp" | "/org/cua/KWinMvp/agent1"),
        "unsupported native agent endpoint"
    );
    let bus = zbus::Proxy::new(
        conn,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
    )
    .await?;
    let owner: String = bus.call("GetNameOwner", &("org.cua.KWinMvp",)).await?;
    runtime::check_owner(&bus, &owner).await?;
    Ok(zbus::Proxy::new(conn, owner, endpoint.to_owned(), "org.cua.KWinMvp").await?)
}
pub(super) async fn state(p: &zbus::Proxy<'_>) -> anyhow::Result<Value> {
    let raw: String = p.call("State", &()).await?;
    let value: Value = serde_json::from_str(&raw)?;
    runtime::check_state(&value)?;
    anyhow::ensure!(value["protocol"] == 1, "unsupported KWin MVP protocol");
    anyhow::ensure!(
        value["control_revision_check"] == true && value["control"]["revision"].as_u64().is_some(),
        "KWin MVP control revision checks unavailable; update the disposable compositor effect"
    );
    Ok(value)
}
/// Read-only prerequisite data; never expose control/task secrets.
/// Internal attribution snapshot, never a grant or generic desktop fallback.
pub async fn owned_native_windows(pid: u32) -> anyhow::Result<Vec<Value>> {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let conn = runtime::connection().await?;
        let p = proxy(&conn).await?;
        let s = state(&p).await?;
        Ok(s["windows"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("missing native windows"))?
            .iter()
            .filter(|w| w["pid"] == pid && w["native"] == true)
            .cloned()
            .collect())
    })
    .await?
}

// The checked enumeration path is used by security-sensitive guards. A
// broken provider and an empty desktop must remain distinguishable.
fn checked_windows(snapshot: &Value) -> anyhow::Result<Vec<WindowInfo>> {
    use anyhow::Context as _;
    let rows = snapshot["windows"]
        .as_array()
        .context("missing native windows")?;
    let mut seen = std::collections::HashSet::new();
    rows.iter()
        .map(|w| {
            let xid = w["token"].as_u64().context("missing native token")?;
            anyhow::ensure!(
                xid != 0 && seen.insert(xid),
                "invalid or repeated native token"
            );
            let frame = w["frame"].as_array().context("missing native frame")?;
            anyhow::ensure!(frame.len() == 4, "invalid native frame");
            let position = |v: &Value| {
                v.as_f64()
                    .filter(|v| (i32::MIN as f64..=i32::MAX as f64).contains(v))
                    .map(|v| v as i32)
                    .context("non-representable native position")
            };
            let extent = |v: &Value| {
                v.as_f64()
                    .filter(|v| (0.0..=u32::MAX as f64).contains(v))
                    .map(|v| v as u32)
                    .context("non-representable native extent")
            };
            Ok(WindowInfo {
                xid,
                pid: Some(u32::try_from(
                    w["pid"].as_u64().context("missing native pid")?,
                )?),
                app_name: w["app"].as_str().context("missing native app")?.into(),
                title: w["title"].as_str().context("missing native title")?.into(),
                is_on_screen: true,
                z_index: None,
                x: position(&frame[0])?,
                y: position(&frame[1])?,
                width: extent(&frame[2])?,
                height: extent(&frame[3])?,
            })
        })
        .collect()
}

pub fn list_windows_checked() -> anyhow::Result<Vec<WindowInfo>> {
    std::thread::Builder::new()
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            rt.block_on(async {
                let conn = runtime::connection().await?;
                let p = proxy(&conn).await?;
                let snapshot =
                    tokio::time::timeout(std::time::Duration::from_secs(2), state(&p)).await??;
                checked_windows(&snapshot)
            })
        })?
        .join()
        .map_err(|_| anyhow::anyhow!("KWin enumeration thread failed"))?
}

#[cfg(test)]
mod checked_enumeration_tests {
    use super::*;
    #[test]
    fn partial_or_invalid_list_never_becomes_a_successful_security_check() {
        let window =
            json!({"token":17,"pid":91,"app":"fixture","title":"one","frame":[-3.0,7.0,300,100]});
        assert!(checked_windows(&json!({"windows":[]})).unwrap().is_empty());
        assert_eq!(
            checked_windows(&json!({"windows":[window]})).unwrap()[0].xid,
            17
        );
        assert!(checked_windows(&json!({})).is_err());
        assert!(checked_windows(&json!({"windows":[window,window]})).is_err());
        for (key, value) in [
            ("frame", json!([1])),
            ("frame", json!([0, 0, -1, 10])),
            ("token", json!(0)),
            ("pid", json!(1u64 << 32)),
            ("title", Value::Null),
        ] {
            let mut invalid = window.clone();
            invalid["token"] = json!(18);
            invalid[key] = value;
            assert!(checked_windows(&json!({"windows":[window,invalid]})).is_err());
        }
    }
}
