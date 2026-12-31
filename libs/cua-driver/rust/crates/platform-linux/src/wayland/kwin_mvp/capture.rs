// SPDX-License-Identifier: MIT

//! Window capture, and the bindings that tie a later action to what was seen.
use super::*;
use cua_driver_core::{image_utils::RgbaFrame, os::RawCapture};

/// Native transient topology for observation only. This does not grant input
/// to foreign-client dialogs or permit pixel actions against their parent.
pub fn window_relations(
    pid: u32,
    token: u64,
    paired: Option<&CaptureBinding>,
) -> anyhow::Result<(Vec<Value>, Vec<Value>)> {
    let paired = paired.cloned();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let conn = runtime::connection().await?;
            let p = contexts::for_window(&conn, token, Some(pid)).await?;
            let s = tokio::time::timeout(std::time::Duration::from_secs(2), state(&p)).await??;
            let identity = window_identity(&s, token, Some(pid))?;
            if let Some(bound) = paired {
                bound.check_snapshot(&s, token, Some(pid))?;
            }
            let ws = s["windows"]
                .as_array()
                .ok_or_else(|| anyhow::anyhow!("missing native windows"))?;
            let mut dialogs = Vec::new();
            let mut popups = Vec::new();
            for w in ws {
                if w["id"] == identity["id"] || w["minimized"] == true {
                    continue;
                }
                if w["transient_for"] != identity["id"] && w["control_root"] != identity["id"] {
                    continue;
                }
                let frame = &w["frame"];
                let parent = ws
                    .iter()
                    .find(|p| p["id"] == w["transient_for"])
                    .map(|p| p["token"].clone());
                let mut relation = json!({"window_id":w["token"], "title":w["title"],
                    "transient_for":parent, "modal":w["modal"],
                    "bounds":{"x":frame[0],"y":frame[1],"width":frame[2],"height":frame[3]}});
                if w["pid"] != pid {
                    relation["owning_pid"] = w["pid"].clone();
                }
                if w["popup"] == true {
                    popups.push(relation);
                } else {
                    dialogs.push(relation);
                }
            }
            Ok((dialogs, popups))
        })
    })
    .join()
    .map_err(|_| anyhow::anyhow!("native topology worker panicked"))?
}

/// Local experiment: capture an exact authenticated target via KWin ScreenShot2.
/// The separate helper has a normal executable-matched desktop permission;
/// no compositor permission bypass and no output-cropping fallback.
#[derive(Clone)]
pub struct CaptureBinding {
    pub(super) identity: Value,
    pub(super) native: (u32, u32),
    pub(super) encoded: (u32, u32),
    pub(super) control: Value,
}

impl CaptureBinding {
    fn frame(&self) -> anyhow::Result<[f64; 4]> {
        let sides: [f64; 4] = serde_json::from_value(self.identity["frame"].clone())?;
        anyhow::ensure!(sides[2] > 0. && sides[3] > 0., "Empty window frame");
        Ok(sides)
    }
    pub(super) fn check_snapshot(
        &self,
        snapshot: &Value,
        token: u64,
        pid: Option<u32>,
    ) -> anyhow::Result<()> {
        let current = window_identity(snapshot, token, pid)?;
        anyhow::ensure!(
            self.identity["title"] == current["title"],
            "kwin_capture_stale: window title changed, as can happen on the first edit or save. Inspect a fresh screenshot before continuing and skip delivered steps"
        );
        anyhow::ensure!(
            self.identity == current,
            "kwin_capture_stale: native identity, geometry, visibility or scale changed"
        );
        let control = control_observation(snapshot, token, pid)?;
        anyhow::ensure!(
            same_control_binding(&control, &self.control),
            "kwin_capture_stale: control authority changed"
        );
        anyhow::ensure!(
            !contexts::task_blocks_window(snapshot, &self.identity["id"]),
            "kwin_task_paused: perception stops during takeover"
        );
        Ok(())
    }
}

#[cfg(test)]
mod paired_observation_tests {
    use super::*;

    fn sample() -> (Value, CaptureBinding) {
        let state = json!({
            "epoch":"test", "agent_endpoint":"/org/cua/KWinMvp/agent1",
            "windows":[{"id":"editor","token":7,"pid":41,"native":true,"shown":true,
                "frame":[0,0,600,400],"title":"notes","scale":1}],
            "control":{"active":true,"target":"editor","revision":3,
                "task":{"window_id":"editor","state":"running"}}
        });
        let bound = CaptureBinding {
            identity: window_identity(&state, 7, Some(41)).unwrap(),
            native: (600, 400),
            encoded: (600, 400),
            control: control_observation(&state, 7, Some(41)).unwrap(),
        };
        (state, bound)
    }

    #[test]
    fn a_first_edit_requires_a_new_image_without_disclosing_the_title() {
        let (mut state, bound) = sample();
        state["windows"][0]["title"] = json!("notes *");
        let refusal = bound
            .check_snapshot(&state, 7, Some(41))
            .unwrap_err()
            .to_string();
        assert!(refusal.contains("kwin_capture_stale: window title changed"));
        assert!(refusal.contains("fresh screenshot"));
        assert!(!refusal.contains("notes"));
    }

    #[test]
    fn window_drift_discards_the_entire_pair() {
        let (state, bound) = sample();
        bound.check_snapshot(&state, 7, Some(41)).unwrap();
        for (key, value) in [
            ("pid", json!(100)),
            ("token", json!(99)),
            ("id", json!("other")),
            ("scale", json!(1.5)),
            ("title", json!("foreign")),
            ("frame", json!([1, 0, 600, 400])),
            ("shown", json!(false)),
        ] {
            let mut changed = state.clone();
            changed["windows"][0][key] = value;
            assert!(
                bound.check_snapshot(&changed, 7, Some(41)).is_err(),
                "{key}"
            );
        }
    }

    #[test]
    fn same_window_does_not_outlive_an_agent_change_or_takeover() {
        let (state, bound) = sample();
        for (path, value) in [
            ("/epoch", json!("replacement")),
            ("/agent_endpoint", json!("/org/cua/KWinMvp/agent2")),
            ("/control/revision", json!(4)),
            ("/control/task/state", json!("paused")),
        ] {
            let mut changed = state.clone();
            *changed.pointer_mut(path).unwrap() = value;
            assert!(
                bound.check_snapshot(&changed, 7, Some(41)).is_err(),
                "{path}"
            );
        }
    }
}

// Experimental compositor-wide observation, not a claim that this caller owns
// a grant or that all physical input is blocked. Only publish an allowlist:
// native protocol additions must never accidentally expose a control secret.
pub(super) fn same_control_binding(a: &Value, b: &Value) -> bool {
    a["epoch"] == b["epoch"]
        && a["revision"] == b["revision"]
        && a["agent_endpoint"].as_str().unwrap_or("/org/cua/KWinMvp")
            == b["agent_endpoint"].as_str().unwrap_or("/org/cua/KWinMvp")
}
pub(super) fn control_binding_matches(binding: &Value, snapshot: &Value) -> bool {
    same_control_binding(
        binding,
        &json!({"epoch":snapshot["epoch"],"revision":snapshot["control"]["revision"],"agent_endpoint":snapshot["agent_endpoint"]}),
    )
}

fn control_observation(s: &Value, token: u64, pid: Option<u32>) -> anyhow::Result<Value> {
    let identity = window_identity(s, token, pid)?;
    let control = &s["control"];
    let revision = control["revision"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("KWin control revision unavailable"))?;
    let active = control["active"]
        .as_bool()
        .ok_or_else(|| anyhow::anyhow!("KWin control status unavailable"))?;
    Ok(json!({
        "scope": "compositor", "epoch": s["epoch"], "revision": revision,
        "agent_endpoint":s["agent_endpoint"].as_str().unwrap_or("/org/cua/KWinMvp"),
        "active": active, "affects_target": active && (control["target"] == identity["id"] || control["target"] == identity["control_root"]),
        "reason": control["reason"], "remaining_ms": control["remaining_ms"],
        "physical_input_blocked": false,
        "agent_blocked_by_user": identity["agent_blocked_by_user"],
        "input_filter": control["input_filter"], "focus_guard": control["focus_guard"],
        "sharing": control["sharing"], "sharing_reason": control["sharing_reason"],
        "user_active": control["user_active"],
        "experimental": true
    }))
}

/// Spans both arms of a read, including a tree that finishes after the
/// image. Nothing is published if either arm crossed a change of authority.
pub(crate) struct WindowProof {
    pid: u32,
    token: u64,
    initial: CaptureBinding,
    captured: std::sync::OnceLock<CaptureBinding>,
    withheld: std::sync::OnceLock<&'static str>,
}

impl WindowProof {
    pub(crate) fn begin(pid: u32, token: u64) -> anyhow::Result<(WindowInfo, Self)> {
        anyhow::ensure!(
            runtime::enabled() && crate::wayland::is_wayland(),
            "Agent Seats requires an admitted Wayland session"
        );
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            rt.block_on(async {
                let conn = runtime::connection().await?;
                let p = contexts::for_window(&conn, token, Some(pid)).await?;
                let s =
                    tokio::time::timeout(std::time::Duration::from_secs(2), state(&p)).await??;
                let info = checked_windows(&s)?
                    .into_iter()
                    .find(|w| w.xid == token && w.pid == Some(pid))
                    .ok_or_else(|| anyhow::anyhow!("Native target not found"))?;
                let initial = CaptureBinding {
                    identity: window_identity(&s, token, Some(pid))?,
                    control: control_observation(&s, token, Some(pid))?,
                    native: (0, 0),
                    encoded: (0, 0),
                };
                initial.check_snapshot(&s, token, Some(pid))?;
                initial.frame()?;
                Ok((
                    info,
                    Self {
                        pid,
                        token,
                        initial,
                        captured: Default::default(),
                        withheld: Default::default(),
                    },
                ))
            })
        })
        .join()
        .map_err(|_| anyhow::anyhow!("KWin control observation worker panicked"))?
    }

    pub(crate) fn picture(&self) -> anyhow::Result<cua_driver_core::os::WindowShot> {
        use cua_driver_core::{
            accessibility::Frame,
            os::{Extent, WindowShot},
        };
        let (pixels, bound) = capture_bound(self.token, Some(self.pid))?;
        anyhow::ensure!(
            bound.identity == self.initial.identity
                && same_control_binding(&bound.control, &self.initial.control),
            "Native identity or control changed during observation"
        );
        let extent = Extent::At(Frame::Points(bound.frame()?));
        anyhow::ensure!(self.captured.set(bound).is_ok(), "Duplicate frame");
        Ok(WindowShot {
            pixels,
            extent,
            composited: false,
            overlay: None,
        })
    }

    pub(crate) fn bindable(&self, scoped: bool) -> bool {
        let reason = if scoped {
            crate::atspi::native::kwin_element_geometry_refusal(self.pid)
        } else {
            Some("native_frame_unproven")
        };
        if let Some(code) = reason {
            let _ = self.withheld.set(code);
            return false;
        }
        true
    }
}

impl cua_driver_core::window_control::WindowBinding for WindowProof {
    fn validate(
        &self,
        pictured: bool,
    ) -> Result<cua_driver_core::window_control::WindowContext, cua_driver_core::os::Refusal> {
        use cua_driver_core::os::{Refusal, RefusalCode};
        let invalid =
            |e: anyhow::Error| Refusal::new(RefusalCode::SurfaceIdentityUnproven, e.to_string());
        if pictured && self.captured.get().is_none() {
            return Err(invalid(anyhow::anyhow!("Unbound compositor image")));
        }
        let (dialogs, popups) =
            window_relations(self.pid, self.token, Some(&self.initial)).map_err(invalid)?;
        Ok(cua_driver_core::window_control::WindowContext {
            control: ("kwin_control", self.initial.control.clone()),
            dialogs,
            popups,
            targeting_refusal: self.withheld.get().copied(),
        })
    }
    fn publish(
        &self,
        owner: Option<&str>,
        image: Option<(&str, (u32, u32))>,
        snapshot: Option<u32>,
    ) {
        let Some(bound) = self.captured.get() else {
            return;
        };
        if let Some((id, size)) = image {
            bind_capture(id, bound.clone(), size);
            if let Some(snapshot) = snapshot.filter(|_| self.withheld.get().is_none()) {
                bind_elements(snapshot, bound.clone(), owner);
            }
        }
    }
}

pub(super) fn window_identity(s: &Value, token: u64, pid: Option<u32>) -> anyhow::Result<Value> {
    let w = s["windows"]
        .as_array()
        .and_then(|ws| ws.iter().find(|w| w["token"] == token))
        .ok_or_else(|| anyhow::anyhow!("KWin capture target missing"))?;
    let x11 = if w["native"] == false {
        let records = s["xwayland_client_identity"]["windows"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("kwin_capture_x11_identity_unavailable"))?;
        let matches: Vec<_> = records
            .iter()
            .filter(|r| r["window_id"] == token && r["pid"] == w["pid"])
            .collect();
        anyhow::ensure!(matches.len() == 1, "kwin_capture_x11_identity_unavailable");
        let identity = &matches[0]["capture_identity"];
        anyhow::ensure!(
            identity["version"] == 1
                && identity["valid"] == true
                && identity["pid"] == w["pid"]
                && identity["server"]["valid"] == true
                && identity["server"] == s["xwayland_client_identity"]["server"]
                && identity["connection"]["exists"] == true
                && identity["connection"]["pid"] == w["pid"]
                && identity["connection"]["epoch"]
                    .as_str()
                    .is_some_and(|v| !v.is_empty() && v != "0"),
            "kwin_capture_x11_identity_unavailable"
        );
        Some(identity.clone())
    } else {
        anyhow::ensure!(w["native"] == true, "native Wayland target required");
        None
    };
    anyhow::ensure!(
        w["minimized"] != true
            && w["shown"] != false
            && w["on_current_desktop"] != false
            && w["on_current_activity"] != false,
        "kwin_capture_target_hidden"
    );
    if let Some(pid) = pid {
        anyhow::ensure!(w["pid"] == pid, "capture PID mismatch");
    }
    let mut identity = json!({"epoch":s["epoch"],"id":w["id"],"pid":w["pid"],"token":w["token"],"title":w["title"],"output":w["output"],"client":w["client"],"frame":w["frame"],"buffer":w["buffer"],"scale":w["scale"],"transform":w["transform"],"agent_blocked_by_user":w["agent_blocked_by_user"],"popup":w["popup"],"control_root":w["control_root"]});
    if let Some(x11) = x11 {
        identity["x11_identity"] = x11;
    }
    Ok(identity)
}

#[derive(Clone)]
pub(super) struct NativeTargetBinding {
    pub(super) identity: Value,
    pub(super) control: Value,
    pub(super) session_owner: Option<String>,
}
pub(super) fn element_observation_owned(
    binding: &NativeTargetBinding,
    session: Option<&str>,
) -> bool {
    matches!((binding.session_owner.as_deref(),session),(Some(owner),Some(request)) if !owner.is_empty() && owner==request)
}

pub(super) static ELEMENT_BINDINGS: std::sync::Mutex<
    std::collections::VecDeque<(u32, NativeTargetBinding)>,
> = std::sync::Mutex::new(std::collections::VecDeque::new());
pub fn bind_elements(id: u32, binding: CaptureBinding, session_owner: Option<&str>) {
    bind_target_elements(
        id,
        NativeTargetBinding {
            identity: binding.identity,
            control: binding.control,
            session_owner: session_owner.map(str::to_owned),
        },
    );
}
fn bind_target_elements(id: u32, binding: NativeTargetBinding) {
    let mut entries = ELEMENT_BINDINGS.lock().unwrap();
    while entries.len() >= 256 {
        entries.pop_front();
    }
    entries.push_back((id, binding));
}

static BINDINGS: std::sync::Mutex<std::collections::VecDeque<(String, CaptureBinding)>> =
    std::sync::Mutex::new(std::collections::VecDeque::new());
pub fn bind_capture(id: &str, mut binding: CaptureBinding, encoded: (u32, u32)) {
    binding.encoded = encoded;
    let mut entries = BINDINGS.lock().unwrap();
    while entries.len() >= 256 {
        entries.pop_front();
    }
    entries.push_back((id.into(), binding));
}
pub(super) fn observation_binding(id: &str) -> anyhow::Result<CaptureBinding> {
    let entries = BINDINGS.lock().unwrap();
    let index = entries
        .iter()
        .position(|(key, _)| key == id)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "kwin_capture_missing: expired or unknown capture; obtain a fresh screenshot"
            )
        })?;
    Ok(entries[index].1.clone())
}

pub(crate) fn live_image_size(pid: u32, token: u64, id: &str) -> anyhow::Result<(u32, u32)> {
    let bound = observation_binding(id)?;
    // The identity includes client, frame, buffer, transform and scale. A
    // resize, remap or change of grant invalidates the original native size.
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let conn = runtime::connection().await?;
                let p = contexts::for_window(&conn, token, Some(pid)).await?;
                bound.check_snapshot(&state(&p).await?, token, Some(pid))?;
                Ok(bound.native)
            })
    })
    .join()
    .map_err(|_| anyhow::anyhow!("Native size validation worker failed"))?
}

/// Only the registered helper can ask KWin for this window. Decode its PNG
/// once here so core can resize and encode the same pixels used for targeting.
fn capture_bound(token: u64, pid: Option<u32>) -> anyhow::Result<(RawCapture, CaptureBinding)> {
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let conn = runtime::connection().await?;
            let p = contexts::for_window(&conn, token, pid).await?;
            let before = state(&p).await?;
            let identity = window_identity(&before, token, pid)?;
            anyhow::ensure!(
                !contexts::task_blocks_window(&before, &identity["id"]),
                "kwin_task_paused: screenshots stop during takeover; resume the task before observing"
            );
            let control = control_observation(&before, token, pid)?;
            let mut cmd = tokio::process::Command::new(runtime::capture_helper()?);
            cmd.arg("-")
                .arg(
                    identity["id"]
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("missing UUID"))?,
                )
                .kill_on_drop(true);
            let output = tokio::time::timeout(std::time::Duration::from_secs(5), cmd.output()).await??;
            anyhow::ensure!(
                output.status.success(),
                "KWin capture refused: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let pixels = RawCapture::whole(RgbaFrame::from_png(&output.stdout)?)?;
            let binding = CaptureBinding {
                identity,
                native: pixels.native,
                encoded: pixels.native,
                control,
            };
            binding.check_snapshot(&state(&p).await?, token, pid)?;
            Ok((pixels, binding))
        })
    })
    .join()
    .map_err(|_| anyhow::anyhow!("KWin capture worker panicked"))?
}

#[cfg(test)]
mod fractional_geometry_tests {
    #[test]
    fn exact_kwin_rect_survives_json_relay() {
        // Physical pixel boundaries at 175% from a real KWrite frame.
        let raw = "[985.1428571428571,622.8571428571429,594.8571428571429]";
        let rect: serde_json::Value = serde_json::from_str(raw).unwrap();
        for (index, decimal) in raw[1..raw.len() - 1].split(',').enumerate() {
            let expected = decimal.parse::<f64>().unwrap();
            assert_eq!(rect[index].as_f64().unwrap().to_bits(), expected.to_bits());
            assert_eq!(rect[index].to_string().parse::<f64>().unwrap(), expected);
        }
    }
}
