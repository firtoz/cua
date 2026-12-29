// SPDX-License-Identifier: MIT

//! Guarded native input for the exact window an agent controls.
use super::*;
use cua_driver_core::os::{DeliveryOutcome, Refusal};

/// How long an action waits for the user to finish in a shared window.
const USER_WAIT: std::time::Duration = std::time::Duration::from_secs(8);

fn user_is_busy(snapshot: &Value) -> bool {
    let control = &snapshot["control"];
    control["active"] == true && control["sharing"] == "shared" && control["user_active"] == true
}

/// State once the user is idle in a shared window. The agent yields; it never
/// interrupts a click, drag or typing. The effect checks again on delivery.
async fn settled_state(p: &zbus::Proxy<'_>) -> anyhow::Result<Value> {
    let started = std::time::Instant::now();
    loop {
        let snapshot = state(p).await?;
        if !user_is_busy(&snapshot) {
            return Ok(snapshot);
        }
        anyhow::ensure!(
            started.elapsed() < USER_WAIT,
            "window_control_user_active: the user is using this app; nothing was sent; observe and try again"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

use crate::os::Native;
use cua_driver_core::{
    command::{Call, DeliveryMode},
    element_token::ResolvedElement,
    os::{Click, Drag, Hover, Input, Key, RefusalCode, Scroll, Sent, Text},
};

pub(crate) fn unavailable() -> Refusal {
    refusal(
        "kwin_route_unavailable",
        "No isolated route for this operation; nothing sent",
    )
}

fn refusal(code: &str, message: &str) -> Refusal {
    let kind = match code {
        "invalid_arguments" => RefusalCode::InvalidArguments,
        "kwin_element_stale" => RefusalCode::StaleElementToken,
        "user_active" | "window_control_user_active" => RefusalCode::UserBusy,
        "kwin_control_changed" | "kwin_capture_stale" => RefusalCode::SurfaceIdentityUnproven,
        "kwin_element_wrong_owner"
        | "window_control_target_mismatch"
        | "window_control_revoked"
        | "window_control_not_acquired" => RefusalCode::PermissionDenied,
        _ => RefusalCode::BackgroundUnavailable,
    };
    Refusal::new(kind, format!("{code}: {message}"))
}

fn target<T>(i: &Input<Native, T>) -> Result<Value, Refusal> {
    if !enabled()
        || i.desktop
        || i.call.desktop_scope
        || i.call.desktop_frame
        || i.call.delivery == DeliveryMode::Foreground
        || i.pid == 0
        || i.window_id.is_none_or(|id| id == 0)
    {
        return Err(unavailable());
    }
    Ok(json!({"pid":i.pid, "window_id":i.window_id}))
}

async fn pointer<T>(
    os: &Native,
    i: Input<Native, T>,
    mut request: Value,
    path: &[(f64, f64)],
) -> Sent {
    let mut binding = None;
    let (x, y) = if let ResolvedElement::Element {
        snapshot_id,
        element,
        window_id,
        ..
    } = i.element
    {
        if i.point.is_some()
            || i.call.capture_id.is_some()
            || i.call.admitted_image().is_some()
            || Some(window_id) != i.window_id
        {
            return Err(refusal(
                "invalid_arguments",
                "Use one full token for the exact target; omit coordinates",
            ));
        }
        let b = owned_element(snapshot_id, i.pid, window_id, &i.call)?;
        if element.disabled {
            return Err(refusal(
                "kwin_element_unavailable",
                "Observation showed a disabled control",
            ));
        }
        let pid = i.pid;
        let (x, y, w, h) = tokio::task::spawn_blocking(move || {
            crate::atspi::native::kwin_control_bounds(&element, pid, window_id)
        })
        .await
        .map_err(Refusal::task)?
        .map_err(|_| {
            refusal(
                "kwin_element_unavailable",
                "Element is unsupported, stale, hidden, disabled or unresponsive; observe again",
            )
        })?;
        binding = Some(b);
        (x + f64::from(w) / 2.0, y + f64::from(h) / 2.0)
    } else if let Some(id) = i.call.capture_id.as_deref() {
        // Core's hover, drag and scroll have already spent and transformed
        // their capture. Click defers that admission to this boundary.
        let admitted = i.admit_pixels(os, false, path).await?;
        request["capture_id"] = json!(id);
        admitted.point()
    } else if let (Some(id), Some(point)) = (i.call.admitted_image(), i.point) {
        request["capture_id"] = json!(id);
        point
    } else {
        return Err(refusal(
            "invalid_arguments",
            "Use an element token or fresh window capture_id",
        ));
    };
    request["x"] = json!(x);
    request["y"] = json!(y);
    input(
        &i.call,
        &request,
        &os.state.kwin_controls,
        None,
        binding,
        path,
    )
    .await
}

fn owned_element(
    id: u32,
    pid: u32,
    window: u64,
    call: &Call,
) -> Result<NativeTargetBinding, Refusal> {
    let binding = ELEMENT_BINDINGS
        .lock()
        .unwrap()
        .iter()
        .find(|(key, _)| *key == id)
        .map(|(_, b)| b.clone())
        .ok_or_else(|| {
            refusal(
                "kwin_element_stale",
                "Observe elements with a screenshot before acting",
            )
        })?;
    if !element_observation_owned(&binding, call.session()) {
        return Err(refusal(
            "kwin_element_wrong_owner",
            "Observe this element on the same authenticated session",
        ));
    }
    if binding.identity["pid"] != pid || binding.identity["token"] != window {
        return Err(refusal("kwin_element_stale", "Element target mismatch"));
    }
    Ok(binding)
}

pub(crate) async fn click(os: &Native, i: Input<Native, Click>) -> Sent {
    let mut request = target(&i)?;
    if i.action.hold.is_some()
        || i.action.action != "press"
        || !matches!(
            (i.action.button.as_str(), i.action.count),
            ("left", 1 | 2) | ("right", 1)
        )
    {
        return Err(unavailable());
    }
    request["button"] = json!(i.action.button);
    request["count"] = json!(i.action.count);
    request["modifier"] = json!(i.action.modifiers);
    pointer(os, i, request, &[]).await
}

pub(crate) async fn set_value(os: &Native, i: Input<Native, String>) -> Sent {
    let mut request = target(&i)?;
    let ResolvedElement::Element { element, .. } = &i.element else {
        return Err(refusal("invalid_arguments", "Use a verified element token"));
    };
    request["_kwin_operation"] = json!("set_value");
    request["semantic"] = crate::atspi::native::value_request(element, i.pid, &i.action)
        .map_err(|e| Refusal::new(RefusalCode::SetValueUnavailable, e.to_string()))?;
    pointer(os, i, request, &[]).await
}

pub(crate) async fn hover(os: &Native, i: Input<Native, Hover>) -> Sent {
    let mut request = target(&i)?;
    request["_kwin_operation"] = json!("move");
    let dwell = i.action.dwell_ms;
    let result = pointer(os, i, request, &[]).await?;
    if let Some(ms) = dwell {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }
    Ok(result)
}

pub(crate) async fn scroll(os: &Native, i: Input<Native, Scroll>) -> Sent {
    let mut request = target(&i)?;
    request["_kwin_operation"] = json!("scroll");
    request["direction"] = json!(i.action.direction.as_str());
    request["by"] = json!(i.action.by.as_str());
    request["amount"] = json!(i.action.amount);
    pointer(os, i, request, &[]).await
}

pub(crate) async fn drag(os: &Native, i: Input<Native, Drag>) -> Sent {
    let mut request = target(&i)?;
    if !i.action.modifiers.is_empty() || i.action.button != "left" {
        return Err(unavailable());
    }
    let points = i.action.path.waypoints();
    let end = i.action.path.end();
    let intermediate = points[1..points.len() - 1].to_vec();
    request["_kwin_operation"] = json!("drag");
    request["to_x"] = json!(end.0);
    request["to_y"] = json!(end.1);
    request["duration_ms"] = json!(i.action.duration_ms);
    request["steps"] = json!(i.action.path.step_count());
    pointer(os, i, request, &intermediate).await
}

fn keyboard<T>(i: &Input<Native, T>) -> Result<Value, Refusal> {
    let mut request = target(i)?;
    if i.index().is_some()
        || i.point.is_some()
        || i.call.capture_id.is_some()
        || i.call.admitted_image().is_some()
    {
        return Err(refusal(
            "invalid_arguments",
            "Click a field before typing; combined targeting is unsupported",
        ));
    }
    request["x"] = json!(0);
    request["y"] = json!(0);
    Ok(request)
}

pub(crate) async fn key(os: &Native, i: Input<Native, Key>) -> Sent {
    let mut request = keyboard(&i)?;
    let (combo, key) = crate::os::split_key_combo(&i.action.key);
    let mut modifiers = i.action.modifiers;
    modifiers.extend(combo);
    request["key"] = json!(key);
    request["modifiers"] = json!(modifiers);
    input(
        &i.call,
        &request,
        &os.state.kwin_controls,
        Some(""),
        None,
        &[],
    )
    .await
}

pub(crate) async fn type_text(os: &Native, i: Input<Native, Text>) -> Sent {
    let request = keyboard(&i)?;
    if i.action.delay_ms.unwrap_or_default() != 0 {
        return Err(unavailable());
    }
    input(
        &i.call,
        &request,
        &os.state.kwin_controls,
        Some(&i.action.text),
        None,
        &[],
    )
    .await
}

/// Effect frames: client-relative [x, y, ms] from press point to release
/// point, evenly timed over the drag duration.
fn drag_frames(
    start: (f64, f64),
    path: &[(f64, f64)],
    end: (f64, f64),
    client: (f64, f64, f64, f64),
    duration_ms: u64,
) -> anyhow::Result<Value> {
    let points: Vec<(f64, f64)> = std::iter::once(start)
        .chain(path.iter().copied())
        .chain(std::iter::once(end))
        .map(|p| (p.0 - client.0, p.1 - client.1))
        .collect();
    let segments = (points.len() - 1) as u64;
    anyhow::ensure!(
        (segments..=5000).contains(&duration_ms),
        "a drag path needs duration_ms between one per point ({segments}) and 5000"
    );
    let mut frames = Vec::with_capacity(points.len());
    for (index, (x, y)) in points.into_iter().enumerate() {
        anyhow::ensure!(
            x >= 0.0 && y >= 0.0 && x < client.2 && y < client.3,
            "drag path leaves the target window"
        );
        frames.push(json!([
            x,
            y,
            duration_ms as f64 * index as f64 / segments as f64
        ]));
    }
    Ok(Value::Array(frames))
}

fn pointer_modifiers(args: &Value) -> Result<Vec<&str>, &'static str> {
    let Some(value) = args.get("modifier") else {
        return Ok(Vec::new());
    };
    let Some(values) = value.as_array() else {
        return Err("click.modifier must be an array");
    };
    if values.is_empty() {
        return Ok(Vec::new());
    }
    if args.get("_kwin_operation").is_some()
        || args.get("key").is_some()
        || args.get("modifiers").is_some()
    {
        return Err("modifier applies only to click");
    }
    if values.len() > 4 {
        return Err("at most four click modifiers supported");
    }
    values
        .iter()
        .map(|value| match value.as_str() {
            Some("ctrl" | "control") => Ok("ctrl"),
            Some("shift") => Ok("shift"),
            Some("alt") => Ok("alt"),
            Some("super" | "meta") => Ok("super"),
            _ => Err("unsupported click modifier"),
        })
        .collect()
}

#[cfg(test)]
mod drag_path_tests {
    use super::*;
    #[test]
    fn frames_run_from_press_to_release_inside_the_client() {
        let path = [(120.0, 230.0), (140.0, 235.0)];
        let frames = drag_frames(
            (110.0, 210.0),
            &path,
            (160.0, 220.0),
            (100.0, 200.0, 300.0, 200.0),
            600,
        )
        .unwrap();
        assert_eq!(
            frames,
            json!([
                [10.0, 10.0, 0.0],
                [20.0, 30.0, 200.0],
                [40.0, 35.0, 400.0],
                [60.0, 20.0, 600.0]
            ])
        );
    }
    #[test]
    fn malformed_or_escaping_paths_refuse() {
        let client = (0.0, 0.0, 100.0, 100.0);
        assert!(drag_frames((1.0, 1.0), &[(150.0, 5.0)], (2.0, 2.0), client, 500).is_err());
        assert!(drag_frames((1.0, 1.0), &[(5.0, 5.0)], (2.0, 2.0), client, 1).is_err());
        assert!(drag_frames((1.0, 1.0), &[(5.0, 5.0)], (2.0, 2.0), client, 5001).is_err());
    }
}

#[cfg(test)]
mod pointer_modifier_tests {
    use super::*;
    #[test]
    fn preserves_supported_click_modifiers_and_rejects_unrelated_inputs() {
        assert_eq!(
            pointer_modifiers(&json!({"modifier":["control","shift","alt","meta"]})).unwrap(),
            vec!["ctrl", "shift", "alt", "super"]
        );
        for args in [
            json!({"modifier":"shift"}),
            json!({"modifier":[null]}),
            json!({"modifier":["caps"]}),
            json!({"modifier":["shift"],"_kwin_operation":"drag"}),
            json!({"modifier":["shift"],"modifiers":["ctrl"]}),
            json!({"modifier":["ctrl","ctrl","ctrl","ctrl","ctrl"]}),
        ] {
            assert!(pointer_modifiers(&args).is_err());
        }
        assert!(pointer_modifiers(&json!({"modifier":[]}))
            .unwrap()
            .is_empty());
    }
}

async fn input(
    call: &Call,
    args: &Value,
    controls: &Controls,
    text: Option<&str>,
    element_binding: Option<NativeTargetBinding>,
    waypoints: &[(f64, f64)],
) -> Result<DeliveryOutcome, Refusal> {
    let refuse = |message: &str| Err(refusal("kwin_mvp_unsupported", message));
    let capture_id = args.get("capture_id").and_then(Value::as_str);
    let pointer_modifiers = match pointer_modifiers(args) {
        Ok(modifiers) => modifiers,
        Err(detail) => return refuse(detail),
    };
    let Some(pid) = args["pid"].as_u64() else {
        return refuse("pid required");
    };
    let Some(token) = args["window_id"].as_u64() else {
        return refuse("window_id required");
    };
    let Some(x) = args["x"].as_f64() else {
        return refuse("x required");
    };
    let Some(y) = args["y"].as_f64() else {
        return refuse("y required");
    };
    let prepared: anyhow::Result<_>=async {
        let conn=runtime::connection().await?;
        let p=contexts::for_args(&conn,args).await?;
        let snapshot=settled_state(&p).await?;
        let w=snapshot["windows"].as_array().and_then(|ws|ws.iter().find(|w|w["pid"]==pid&&w["token"]==token)).ok_or_else(||anyhow::anyhow!("exact KWin target missing"))?;
        let c=&w["client"];
        let mut end = (args["to_x"].as_f64().unwrap_or(0.0), args["to_y"].as_f64().unwrap_or(0.0));
        let mut path = waypoints.to_vec();
        let (x, y) = if let Some(capture_id) = capture_id {
            let bound = observation_binding(capture_id)?;
            bound.check_snapshot(&snapshot, token, Some(pid as u32))?;
            // The engine already mapped every point, including region offsets
            // and downscaling, under the session's one-shot admission.
            let frame = &bound.identity["frame"];
            let project = |(px,py):(f64,f64)| (
                frame[0].as_f64().unwrap()+px*frame[2].as_f64().unwrap()/f64::from(bound.native.0),
                frame[1].as_f64().unwrap()+py*frame[3].as_f64().unwrap()/f64::from(bound.native.1));
            for point in &mut path { *point = project(*point); }
            end = project(end);
            project((x,y))
        } else if let Some(bound)=element_binding {
            anyhow::ensure!(control_binding_matches(&bound.control,&snapshot),"kwin_control_changed: control changed after observing elements");
            anyhow::ensure!(bound.identity==window_identity(&snapshot,token,Some(pid as u32))?,"kwin_element_stale: target identity or geometry changed");
            anyhow::ensure!(x>=0.0 && y>=0.0 && x<c[2].as_f64().unwrap() && y<c[3].as_f64().unwrap(),"element outside native client");
            (x+c[0].as_f64().unwrap(),y+c[1].as_f64().unwrap())
        } else {(x,y)};
        let action_token = controls.authorize_action(call, args, &conn, &snapshot).await?;
        anyhow::ensure!(action_token.is_some(), "window_control_not_acquired: acquire this window before input");
        if args["_kwin_operation"]=="scroll" && args["by"]=="page" {
            anyhow::ensure!(snapshot["native_page_scroll"]==1,"native page scroll runtime unavailable");
            anyhow::ensure!(action_token.is_some(),"window_control_not_acquired: page scroll requires an owned reservation");
        }
        if !pointer_modifiers.is_empty() {
            anyhow::ensure!(snapshot["native_modified_click"]==1,"modified click runtime unavailable");
            anyhow::ensure!(action_token.is_some(),"window_control_not_acquired: modified clicks require an owned reservation");
        }

        let mut request=json!({"control_revision":snapshot["control"]["revision"],"epoch":snapshot["epoch"],"id":w["id"],"token":token,"pid":pid,"client":c,"frame":w["frame"],"buffer":w["buffer"],"scale":w["scale"],"transform":w["transform"],"x":x-c[0].as_f64().ok_or_else(||anyhow::anyhow!("missing geometry"))?,"y":y-c[1].as_f64().ok_or_else(||anyhow::anyhow!("missing geometry"))?,"sequence":1,"text":text,"key":args.get("key"),"modifiers":args.get("modifiers"),"operation":args.get("_kwin_operation"),"button":args.get("button"),"count":args.get("count"),"direction":args.get("direction"),"amount":args.get("amount"),"by":args.get("by"),"to_x":end.0-c[0].as_f64().unwrap(),"to_y":end.1-c[1].as_f64().unwrap(),"duration_ms":args.get("duration_ms"),"steps":args.get("steps")});
        if args["_kwin_operation"] == "set_value" {
            anyhow::ensure!(snapshot["native_direct_value"] == 1, "Native value writes unavailable");
            request["semantic"] = args["semantic"].clone();
        }
        request["pointer_modifiers"] = json!(pointer_modifiers);
        if !path.is_empty() {
            anyhow::ensure!(snapshot["native_drag_path"]==1, "native_drag_path_unavailable: this KWin effect only performs straight drags; omit path");
            let client=(c[0].as_f64().unwrap(),c[1].as_f64().unwrap(),c[2].as_f64().unwrap(),c[3].as_f64().unwrap());
            request["motion_path"]=drag_frames((x,y),&path,end,client,args["duration_ms"].as_u64().unwrap_or(500))?;
        }
        let config = motion::MotionConfig::default();
        if action_token.is_some() {
            controls.ensure_owner(call,&snapshot).await?;
            if snapshot["native_idle_hide"]==1 {request["idle"]=motion::idle_configuration(&config);}
        }
        if args["_kwin_operation"]=="move" && snapshot["native_cursor_motion"]==1 && snapshot["agentFocus"]==w["id"] {
            let start=(snapshot["agent"][0].as_f64().ok_or_else(||anyhow::anyhow!("missing agent position"))?-c[0].as_f64().unwrap(),snapshot["agent"][1].as_f64().ok_or_else(||anyhow::anyhow!("missing agent position"))?-c[1].as_f64().unwrap());
            if (start.0-(x-c[0].as_f64().unwrap())).hypot(start.1-(y-c[1].as_f64().unwrap()))>0.001 {
            let plan=motion::plan(&config,start,(x-c[0].as_f64().unwrap(),y-c[1].as_f64().unwrap()),(c[2].as_f64().unwrap(),c[3].as_f64().unwrap()))?;
            request["motion_path"]=plan["frames"].clone();
            if snapshot["native_visual_spring"]==1 {request["visual_path"]=plan["visual_frames"].clone();}
            request["bounded_linear_fallback"]=plan["bounded_linear_fallback"].clone();
            }
        }
        if let Some(token) = action_token { request["action_token"] = json!(token); }
        let request = request.to_string();
        let endpoint=p.path().as_str().to_owned();
        Ok((conn,request,endpoint))
    }.await;
    let (conn, request, endpoint) = match prepared {
        Ok(v) => v,
        Err(e) if e.to_string().starts_with("window_control_") => {
            let message = e.to_string();
            let code = message
                .split(':')
                .next()
                .unwrap_or("window_control_unavailable");
            return Err(refusal(code, &message));
        }
        Err(e) if e.to_string().starts_with("kwin_control_changed:") => {
            return Err(refusal("kwin_control_changed", &e.to_string()));
        }
        Err(e) => return refuse(&format!("KWin MVP pre-dispatch: {e:#}")),
    };
    let p = match proxy_at(&conn, &endpoint).await {
        Ok(p) => p,
        Err(e) => return refuse(&e.to_string()),
    };
    // Once sent, timeout / reply loss is unknown. Never retry or fall back.
    let dispatched = tokio::time::timeout(
        std::time::Duration::from_secs(
            if matches!(args["_kwin_operation"].as_str(), Some("move" | "drag")) {
                7
            } else {
                3
            },
        ),
        p.call::<_, _, String>(
            if text.is_some() {
                "Text"
            } else if args["_kwin_operation"] == "set_value" {
                "SetValue"
            } else if args["_kwin_operation"] == "move" {
                "Move"
            } else if args["_kwin_operation"] == "scroll" {
                "Scroll"
            } else if args["_kwin_operation"] == "drag" {
                "Drag"
            } else {
                "Click"
            },
            &(request,),
        ),
    )
    .await;
    let reply = dispatched.ok().and_then(Result::ok);
    input_outcome(reply.as_deref(), text.is_some())
}

fn input_outcome(raw: Option<&str>, text: bool) -> Result<DeliveryOutcome, Refusal> {
    use cua_driver_core::action_record::{
        ActionEffect, ActionExecutionRecord, ActionTransport, ActualDelivery, RequestedDelivery,
    };
    let transport = ActionTransport::LinuxKwinIsolatedInput;
    let background = |summary: String| {
        DeliveryOutcome::sent(transport, ActualDelivery::Background).note(summary)
    };
    let reply = raw
        .and_then(|r| serde_json::from_str::<Value>(r).ok())
        .unwrap_or_default();
    let utf16 = reply["delivered_utf16_units"]
        .as_u64()
        .filter(|&u| u <= 512);
    let pages = reply["delivered_page_units"].as_u64().filter(|&u| u <= 50);
    match reply["effect"].as_str() {
        Some("delivered") if reply["code"] == "value_write_acknowledged" => Ok(background(
            "The target acknowledged the value write. Observe the field to confirm its value."
                .into(),
        )),
        Some("unverifiable") => {
            let summary = if let Some(metadata) = reply.get("motion") {
                format!("Native cursor motion completed after final event: {} frames delivered in {} ms; bounded linear fallback: {}. Verify application result independently.",metadata["delivered_frames"],metadata["elapsed_ms"],metadata["bounded_linear_fallback"])
            } else {
                "KWin private-seat input completed delivery; verify application result independently.".to_owned()
            };
            let mut outcome = background(summary);
            if let Some(units) = utf16 {
                outcome = outcome.counted(units as u32);
            }
            if let Some(units) = pages {
                outcome = outcome.counted(units as u32).detail("Native page-wheel chunks delivered; application scroll distance is independent");
            }
            Ok(outcome)
        }
        Some("refused") => {
            let code = reply["code"].as_str().unwrap_or("refused");
            let message = match code {
                "user_active" => "user_active: the user is using this app; nothing was sent; observe and try again".to_owned(),
                "agent_clipboard_unavailable" => "agent_clipboard_unavailable: this app holds the user's clipboard or selection, so the agent's clipboard cannot be used in it; nothing was sent; use type_text, or continue once the user has copied or selected something elsewhere".to_owned(),
                _ => format!("KWin MVP refused: {}",reply["code"]),
            };
            let record = ActionExecutionRecord::builder(
                ActionEffect::Refused,
                transport,
                RequestedDelivery::Background,
            )
            .detail(code)
            .build()
            .expect("valid refusal");
            Err(refusal(code, &message).after(record))
        }
        Some("partial") if utf16.is_some_and(|u| u > 0) => {
            let sent = background(
                "Native text interrupted after a delivered prefix; do not replay".to_owned(),
            )
            .effect(ActionEffect::Partial)
            .counted(utf16.unwrap() as u32)
            .detail("Native literal prefix delivered in UTF-16 units");
            Err(sent.lost("Native text interrupted after a delivered prefix; do not replay"))
        }
        Some("partial") if pages.is_some_and(|u| u > 0) => {
            let sent = background(
                "Native page scroll interrupted after delivered wheel chunks; do not replay"
                    .to_owned(),
            )
            .effect(ActionEffect::Partial)
            .counted(pages.unwrap() as u32)
            .detail("Native page-wheel prefix only; observe before any new action");
            Err(sent
                .lost("Native page scroll interrupted after delivered wheel chunks; do not replay"))
        }
        Some("partial") if !text => {
            let (message, detail) = if reply["code"] == "motion_interrupted" {
                (
                    "Native cursor motion interrupted; do not replay",
                    "motion interrupted; private focus cleared",
                )
            } else {
                (
                    "KWin gesture interrupted after press; do not replay",
                    "press delivered; gesture interrupted; private held state released",
                )
            };
            Err(background(message.to_owned())
                .effect(ActionEffect::Partial)
                .counted(1)
                .detail(detail)
                .lost(message))
        }
        // A missing or malformed acknowledgement cannot prove non-delivery.
        _ => Err(DeliveryOutcome::sent(transport, ActualDelivery::Unknown)
            .detail("transport acknowledgement unavailable")
            .lost("KWin MVP reply lost or invalid; delivery unknown; do not replay")),
    }
}

#[cfg(test)]
mod outcome_tests {
    use super::*;
    use cua_driver_core::action_record::{ActionEffect, ActionTransport, ActualDelivery};

    #[test]
    fn a_completed_delivery_does_not_claim_the_app_changed() {
        let result = input_outcome(
            Some(r#"{"effect":"unverifiable","delivered_utf16_units":3}"#),
            true,
        )
        .unwrap();
        assert_eq!(result.record.delivered_count, Some(3));
        assert_eq!(
            result.record.actual_delivery,
            Some(ActualDelivery::Background)
        );
        assert_eq!(result.record.effect, ActionEffect::Unverifiable);
        assert_eq!(
            result.record.transport,
            ActionTransport::LinuxKwinIsolatedInput
        );
        assert!(result.record.public_result().is_ok());
    }

    #[test]
    fn a_refusal_carries_no_delivery() {
        let refused =
            input_outcome(Some(r#"{"effect":"refused","code":"user_active"}"#), false).unwrap_err();
        assert_eq!(refused.code(), "user_busy");
        let record = refused
            .fault()
            .unwrap()
            .sent
            .as_ref()
            .expect("missing action record");
        assert_eq!(record.effect, ActionEffect::Refused);
        assert_eq!(record.actual_delivery, None);
        assert!(record.public_result().is_ok());
    }

    #[test]
    fn missing_acknowledgements_and_partial_delivery_must_not_be_replayed() {
        for (raw, text, count) in [
            (None, false, None),
            (Some("not JSON"), true, None),
            (
                Some(r#"{"effect":"partial","delivered_utf16_units":513}"#),
                true,
                None,
            ),
            (
                Some(r#"{"effect":"partial","delivered_utf16_units":2}"#),
                true,
                Some(2),
            ),
            (
                Some(r#"{"effect":"partial","delivered_page_units":3}"#),
                false,
                Some(3),
            ),
            (
                Some(r#"{"effect":"partial","code":"motion_interrupted"}"#),
                false,
                Some(1),
            ),
        ] {
            let error = input_outcome(raw, text).unwrap_err();
            assert!(error.to_string().contains("do not replay"));
            let record = error
                .fault()
                .unwrap()
                .sent
                .as_ref()
                .expect("missing action record");
            assert!(record.public_result().is_ok());
            assert_eq!(record.delivered_count, count);
            if count.is_some() {
                assert_eq!(record.effect, ActionEffect::Partial);
                assert_eq!(record.actual_delivery, Some(ActualDelivery::Background));
            } else {
                assert_eq!(record.effect, ActionEffect::Unverifiable);
                assert_eq!(record.actual_delivery, Some(ActualDelivery::Unknown));
            }
        }
    }
}
