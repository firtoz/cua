// SPDX-License-Identifier: MIT

//! Joins the AT-SPI tree of an application to its native windows in a KWin
//! session the driver controls, and proves where one control is.
use super::*;

#[derive(Debug)]
struct KwinFrame {
    ordinal: usize,
    title: String,
    size: (i32, i32),
}

// AT-SPI has no portable Wayland window-id join. Require an exact, unique
// bidirectional caption + rounded logical client-size correlation. KWin
// simplifies caption whitespace; Qt reports integer extents at fractional scale.
// Never use screen origins or application ordering. Duplicates/unmapped/unresponsive peers refuse handles.
fn correlate_isolated_frame(
    frames: &[KwinFrame],
    windows: &[serde_json::Value],
    token: u64,
) -> Option<usize> {
    let target = windows.iter().find(|w| w["token"] == token)?;
    let matches = |f: &KwinFrame, w: &serde_json::Value| kwin_frame_client_offset(f, w).is_some();
    let mut candidates = frames.iter().filter(|f| matches(f, target));
    let f = candidates.next()?;
    if candidates.next().is_some() || windows.iter().filter(|w| matches(f, w)).count() != 1 {
        return None;
    }
    Some(f.ordinal)
}

// A native client or buffer size must match exactly after integer toolkit
// quantization. GTK CSD accessibles include the shadow; their Window coordinates
// are buffer-relative. Never infer an inset or use nearest-size/origin matching.
fn kwin_frame_client_offset(f: &KwinFrame, w: &serde_json::Value) -> Option<(f64, f64)> {
    if f.title.is_empty()
        || w["minimized"] == true
        || f.size.0 <= 0
        || f.size.1 <= 0
        || !w["title"]
            .as_str()?
            .split_whitespace()
            .eq(f.title.split_whitespace())
    {
        return None;
    }
    let size_matches = |g: &serde_json::Value| {
        g[2].as_f64()
            .is_some_and(|v| v.round() == f64::from(f.size.0))
            && g[3]
                .as_f64()
                .is_some_and(|v| v.round() == f64::from(f.size.1))
    };
    let geometry = if size_matches(&w["client"]) {
        &w["client"]
    } else if size_matches(&w["buffer"]) {
        &w["buffer"]
    } else {
        return None;
    };
    let offset = (
        geometry[0].as_f64()? - w["client"][0].as_f64()?,
        geometry[1].as_f64()? - w["client"][1].as_f64()?,
    );
    (offset.0.is_finite() && offset.1.is_finite()).then_some(offset)
}

pub(super) async fn resolve_kwin_frame(
    conn: &AccessibilityConnection,
    pid: u32,
    token: u64,
    seeds: &[RawObjectRef],
) -> Option<usize> {
    let windows = call(crate::wayland::kwin_mvp::owned_native_windows(pid))
        .await?
        .ok()?;
    if let Some(ordinal) = selection::frame_matches(conn, &windows, token, seeds).await {
        return Some(ordinal);
    }
    let mut frames = Vec::new();
    for (ordinal, reference) in seeds.iter().enumerate() {
        let acc = call(accessible_for(conn, reference)).await?.ok()?;
        let title = call(acc.name()).await?.ok()?;
        let proxies = call(acc.proxies()).await?.ok()?;
        let component = call(proxies.component()).await?.ok()?;
        let (_, _, width, height) = call(component.get_extents(CoordType::Screen)).await?.ok()?;
        frames.push(KwinFrame {
            ordinal,
            title,
            size: (width, height),
        });
    }
    correlate_isolated_frame(&frames, &windows, token)
}

/// The client origin KWin attests for the scoped frame in an isolated session.
pub(super) async fn isolated_kwin_origin(
    visited: &[Visited<'_>],
    pid: u32,
    xid: u64,
    scoped_frame: Option<usize>,
) -> Option<(i32, i32)> {
    let scope = scoped_frame?;
    let top = visited
        .iter()
        .find(|v| v.frame_ordinal == scope && v.depth == 0)?;
    let proxies = call(top.acc.proxies()).await?.ok()?;
    let component = call(proxies.component()).await?.ok()?;
    let (_, _, width, height) = call(component.get_extents(CoordType::Screen)).await?.ok()?;
    let windows = call(crate::wayland::kwin_mvp::owned_native_windows(pid))
        .await?
        .ok()?;
    let f = KwinFrame {
        ordinal: scope,
        title: top.name.clone(),
        size: (width, height),
    };
    correlate_isolated_frame(
        &[KwinFrame {
            ordinal: scope,
            title: f.title.clone(),
            size: f.size,
        }],
        &windows,
        xid,
    )?;
    let native = windows.iter().find(|w| w["token"] == xid)?;
    let delta = kwin_frame_client_offset(&f, native)?;
    Some((
        (native["client"][0].as_f64()? + delta.0).round() as i32,
        (native["client"][1].as_f64()? + delta.1).round() as i32,
    ))
}

// GTK3 exposes a push button as "button"; Qt uses "push button". This is
// role admission only: live owner/frame/state/bounds checks still follow.
/// Build the native write proof only for the observed AT-SPI object.
/// kwin_control_bounds rechecks the live process, parent frame, geometry,
/// enabled state, editability or numeric bounds before any dispatch.
pub(crate) fn value_request(
    element: &super::super::snapshot::CachedElement,
    pid: u32,
    value: &str,
) -> Result<serde_json::Value> {
    use serde_json::json;
    let peer = element.object()?;
    let identity = &element.identity;
    anyhow::ensure!(
        !element.disabled
            && !element.in_web_content
            && peer.bus == identity.bus_name
            && peer.path == identity.path
            && peer.bus == identity.frame_bus_name
            && peer.bus.starts_with(':')
            && !identity.frame_path.is_empty(),
        "Unproven value target"
    );
    let mut proof = json!({"pid": pid, "bus": peer.bus, "path": peer.path, "role":element.role,
        "frame_bus":identity.frame_bus_name,"frame_path":identity.frame_path});
    let mut required = StateSet::new(State::Enabled | State::Sensitive | State::Showing);
    if numeric::supported_role(&element.role) {
        let range = element
            .numeric_control
            .ok_or_else(|| anyhow!("Missing observed numeric range"))?;
        let writable = range
            .proof
            .filter(|p| !p.read_only)
            .ok_or_else(|| anyhow!("Numeric target is not writable"))?;
        let n = value.parse::<f64>()?;
        anyhow::ensure!(range.valid(n), "Number outside the observed range");
        proof["kind"] = json!("number");
        proof["value"] = json!(n);
        proof["range"] = json!({"MinimumValue":range.minimum, "MaximumValue":range.maximum, "MinimumIncrement":writable.increment});
    } else {
        anyhow::ensure!(
            matches!(element.role.as_str(), "entry" | "text" | "text box"),
            "Expected a native editor or numeric control"
        );
        anyhow::ensure!(
            !value.contains('\0') && value.encode_utf16().count() <= 16384,
            "Value exceeds native text limits"
        );
        required.insert(State::Editable);
        proof["kind"] = json!("text");
        proof["value"] = json!(value);
    }
    let words = |states: StateSet| [states.bits() as u32, (states.bits() >> 32) as u32];
    proof["required_states"] = json!(words(required));
    proof["forbidden_states"] = json!(words(StateSet::new(State::ReadOnly | State::Defunct)));
    Ok(proof)
}

fn kwin_control_role_supported(role: &str, in_web_content: bool) -> bool {
    !in_web_content
        && matches!(
            role,
            "push button"
                | "button"
                | "check box"
                | "radio button"
                | "entry"
                | "text"
                | "text box"
                | "slider"
                | "spin button"
                | "spin box"
        )
}

/// GTK4 requires the corrected widget-root Window GetExtents contract. Paths,
/// versions, hashes and process environments never grant an exception; each
/// live component must independently advertise the same coordinate contract.
pub(super) const GTK_WIDGET_WINDOW_EXTENTS: &str = "gtk:component-window-extents";

pub(super) const GTK_WIDGET_WINDOW_CONTRACT: &str = "widget-root-v1";

fn kwin_toolkit_geometry_refusal(name: &str, version: &str) -> Option<&'static str> {
    if !name.trim().eq_ignore_ascii_case("gtk") {
        return None;
    }
    match version
        .trim()
        .split('.')
        .next()
        .and_then(|major| major.parse::<u32>().ok())
    {
        Some(3) => None,
        Some(4) => Some("gtk4_geometry_unqualified"),
        _ => Some("toolkit_geometry_unproven"),
    }
}

fn kwin_geometry_contract_policy(
    name: &str,
    version: &str,
    contract: Option<&str>,
) -> (Option<&'static str>, bool) {
    let refusal = kwin_toolkit_geometry_refusal(name, version);
    if refusal == Some("gtk4_geometry_unqualified") && contract == Some(GTK_WIDGET_WINDOW_CONTRACT)
    {
        (None, true)
    } else {
        (refusal, false)
    }
}

pub(super) async fn kwin_geometry_contract(
    conn: &AccessibilityConnection,
    pid: u32,
) -> Result<(Option<&'static str>, bool)> {
    let app = resolve_app_for_pid(conn, pid, 0)
        .await?
        .ok_or_else(|| anyhow!("missing toolkit application"))?;
    let proxies = app.app.proxies().await?;
    let application = proxies.application().await?;
    let name = call(application.toolkit_name())
        .await
        .ok_or_else(|| anyhow!("toolkit metadata timeout"))??;
    let version = call(application.version())
        .await
        .ok_or_else(|| anyhow!("toolkit version timeout"))??;
    let contract =
        if kwin_toolkit_geometry_refusal(&name, &version) == Some("gtk4_geometry_unqualified") {
            Some(
                call(app.app.get_attributes())
                    .await
                    .ok_or_else(|| anyhow!("toolkit contract timeout"))??,
            )
        } else {
            None
        };
    Ok(kwin_geometry_contract_policy(
        &name,
        &version,
        contract
            .as_ref()
            .and_then(|attrs| attrs.get(GTK_WIDGET_WINDOW_EXTENTS).map(String::as_str)),
    ))
}

pub(crate) fn kwin_element_geometry_refusal(pid: u32) -> Option<&'static str> {
    bounded_for(
        Duration::from_millis(500),
        async {
            let conn = shared_connection().await?;
            Ok(kwin_geometry_contract(conn, pid).await?.0)
        },
        || Ok(Some("toolkit_geometry_unproven")),
    )
    .unwrap_or(Some("toolkit_geometry_unproven"))
}

/// Some Qt clients (LibreOffice's KF6 plugin) report the frame in logical
/// pixels but every descendant in device pixels at an integer scale. Prove one
/// integer scale for the whole ancestor chain: some ancestor must span the
/// frame width at that scale, and nothing may extend past the scaled frame.
/// Any other disagreement refuses instead of guessing.
fn kwin_descendant_scale(
    frame: (i32, i32),
    ancestors: &[(i32, i32, i32, i32)],
    element: (i32, i32, i32, i32),
) -> Option<f64> {
    const SLACK: i32 = 2;
    let (fw, fh) = frame;
    if fw <= 0 || fh <= 0 {
        return None;
    }
    let fits = |k: i32, (x, y, w, h): (i32, i32, i32, i32)| {
        w <= 0 || h <= 0 || (x + w <= fw * k + SLACK * k && y + h <= fh * k + SLACK * k)
    };
    let k = (1..=3).find(|&k| {
        ancestors.iter().chain([&element]).all(|&r| fits(k, r))
            && (k == 1
                || ancestors
                    .iter()
                    .any(|&(_, _, w, _)| (w - fw * k).abs() <= SLACK * k))
    })?;
    Some(f64::from(k))
}

/// Experimental KWin: resolve the exact observed native control without mutation.
/// Window-relative coordinates are projected by the compositor adapter, never
/// by stale toolkit screen origins. Web/document coordinates remain unsupported.
pub(crate) fn kwin_control_bounds(
    element: &super::super::snapshot::CachedElement,
    pid: u32,
    token: u64,
) -> Result<(f64, f64, u32, u32)> {
    if !element.in_web_content
        && matches!(element.role.as_str(), "toggle button" | "list item" | "row")
    {
        anyhow::ensure!(
            kwin_element_geometry_refusal(pid).is_none(),
            "selection toolkit geometry unqualified"
        );
        return bounded_for(
            REF_ACTION_BUDGET,
            async {
                let result =
                    selection::validate(shared_connection().await?, element, pid, token).await;
                if let Err(error) = &result {
                    tracing::debug!("selection handle refused: {error:#}");
                }
                result
            },
            || Err(anyhow!("selection identity/model query timed out")),
        );
    }
    anyhow::ensure!(
        kwin_control_role_supported(&element.role, element.in_web_content),
        "only qualified native buttons, toggles, editable fields and numeric controls are supported"
    );
    let reference = element
        .object_ref
        .as_ref()
        .ok_or_else(|| anyhow!("missing proven element identity"))?;
    anyhow::ensure!(
        kwin_element_geometry_refusal(pid).is_none(),
        "native toolkit element geometry is unqualified; use screenshot coordinates"
    );
    bounded_for(
        REF_ACTION_BUDGET,
        async {
            let conn = shared_connection().await?;
            let dbus = atspi::zbus::fdo::DBusProxy::new(conn.connection()).await?;
            let bus = atspi::zbus::names::BusName::try_from(reference.bus.as_str())?;
            anyhow::ensure!(
                reference.bus.starts_with(':')
                    && dbus.get_connection_unix_process_id(bus).await? == pid,
                "element owner changed"
            );
            // Re-prove the exact native window -> AT-SPI top-level join, not
            // merely membership of an arbitrary frame owned by this process.
            let app = resolve_app_for_pid(conn, pid, 0)
                .await?
                .ok_or_else(|| anyhow!("missing application"))?;
            let seeds: Vec<RawObjectRef> = match app.children {
                Some(children) => children,
                None => call(app.app.get_children())
                    .await
                    .ok_or_else(|| anyhow!("application timeout"))??
                    .iter()
                    .filter_map(RawObjectRef::from_atspi)
                    .collect(),
            };
            let ordinal = resolve_kwin_frame(conn, pid, token, &seeds)
                .await
                .ok_or_else(|| anyhow!("native frame correlation unavailable or ambiguous"))?;
            let top = accessible_for(conn, &seeds[ordinal]).await?;
            let title = call(top.name())
                .await
                .ok_or_else(|| anyhow!("frame title timeout"))??;
            let proxies = top.proxies().await?;
            let component = proxies.component().await?;
            let (_, _, width, height) = call(component.get_extents(CoordType::Screen))
                .await
                .ok_or_else(|| anyhow!("frame size timeout"))??;
            let windows = call(crate::wayland::kwin_mvp::owned_native_windows(pid))
                .await
                .ok_or_else(|| anyhow!("native geometry timeout"))??;
            let native = windows
                .iter()
                .find(|w| w["token"] == token)
                .ok_or_else(|| anyhow!("native target lost"))?;
            let offset = kwin_frame_client_offset(
                &KwinFrame {
                    ordinal,
                    title,
                    size: (width, height),
                },
                native,
            )
            .ok_or_else(|| anyhow!("native buffer/client correlation changed"))?;
            let frame = identity_ref(conn, &seeds[ordinal], &mut std::collections::HashMap::new())
                .await
                .ok_or_else(|| anyhow!("frame owner unavailable"))?;
            anyhow::ensure!(
                frame.name == element.identity.frame_bus_name
                    && frame.path == element.identity.frame_path,
                "element belongs to a different native window"
            );
            let (acc, role) = live_accessible(conn, reference).await?;
            anyhow::ensure!(role == element.role, "element role changed");
            let states = call(acc.get_state())
                .await
                .ok_or_else(|| anyhow!("state timeout"))??;
            anyhow::ensure!(
                is_showing_state(&states) && is_enabled_state(&states),
                "element hidden or disabled"
            );
            let mut parent = call(acc.parent())
                .await
                .ok_or_else(|| anyhow!("parent timeout"))??;
            let mut matched = false;
            let mut ancestors = Vec::new();
            for _ in 0..64 {
                let raw =
                    RawObjectRef::from_atspi(&parent).ok_or_else(|| anyhow!("missing parent"))?;
                if raw.name == element.identity.frame_bus_name
                    && raw.path == element.identity.frame_path
                {
                    matched = true;
                    break;
                }
                let p = accessible_for(conn, &raw).await?;
                if let Ok(component) = p.proxies().await?.component().await {
                    ancestors.push(
                        call(component.get_extents(CoordType::Window))
                            .await
                            .ok_or_else(|| anyhow!("ancestor bounds timeout"))??,
                    );
                }
                parent = call(p.parent())
                    .await
                    .ok_or_else(|| anyhow!("parent timeout"))??;
            }
            anyhow::ensure!(matched, "element left its observed frame");
            let proxies = acc.proxies().await?;
            if numeric::supported_role(&role) {
                let observed = element
                    .numeric_control
                    .as_ref()
                    .ok_or_else(|| anyhow!("numeric bounds were not observed"))?;
                let value = proxies.value().await?;
                let (range, current) = tokio::join!(
                    numeric::observe(&value, Some(&states)),
                    call(value.current_value())
                );
                let range = range?;
                let current = current.ok_or_else(|| anyhow!("numeric value timeout"))??;
                anyhow::ensure!(
                    range.valid(current),
                    "numeric provider bounds/value are invalid"
                );
                numeric::validate(observed, &range, &states)?;
            }
            if matches!(role.as_str(), "entry" | "text" | "text box") {
                anyhow::ensure!(
                    states.contains(State::Editable),
                    "text control is not editable"
                );
                // Focus by guarded native click, never EditableText mutation.
                proxies.editable_text().await?;
            }
            let (refusal, widget_contract) = kwin_geometry_contract(conn, pid).await?;
            anyhow::ensure!(
                refusal.is_none(),
                "native toolkit geometry contract changed"
            );
            if widget_contract {
                let attrs = call(acc.get_attributes())
                    .await
                    .ok_or_else(|| anyhow!("component contract timeout"))??;
                anyhow::ensure!(
                    attrs.get(GTK_WIDGET_WINDOW_EXTENTS).map(String::as_str)
                        == Some(GTK_WIDGET_WINDOW_CONTRACT),
                    "native component geometry unqualified"
                );
            }
            let metadata = call(acc.get_attributes())
                .await
                .ok_or_else(|| anyhow!("surface metadata timeout"))??;
            if metadata.contains_key("gtk:component-surface-contract") {
                return selection::control_project(&metadata, &windows, token);
            }
            let component = proxies.component().await?;
            let (x, y, w, h) = call(component.get_extents(CoordType::Window))
                .await
                .ok_or_else(|| anyhow!("bounds timeout"))??;
            anyhow::ensure!(
                x >= 0 && y >= 0 && w > 0 && h > 0,
                "element has no usable window bounds"
            );
            let k = kwin_descendant_scale((width, height), &ancestors, (x, y, w, h)).ok_or_else(
                || anyhow!("element geometry disagrees with its frame; use screenshot coordinates"),
            )?;
            Ok((
                f64::from(x) / k + offset.0,
                f64::from(y) / k + offset.1,
                (f64::from(w) / k).round().max(1.0) as u32,
                (f64::from(h) / k).round().max(1.0) as u32,
            ))
        },
        || Err(anyhow!("element identity/bounds query timed out")),
    )
}

#[cfg(test)]
mod kwin_frame_tests {
    use super::*;
    use serde_json::json;
    fn frame(name: &str) -> KwinFrame {
        KwinFrame {
            ordinal: 7,
            title: name.into(),
            size: (864, 540),
        }
    }
    fn window() -> serde_json::Value {
        json!({"token":2,"title":"Save File — KWrite","client":[0,77.75,863.75,540],"minimized":false})
    }
    #[test]
    fn quantized_client_size_and_caption_whitespace_match_without_using_origin() {
        assert_eq!(
            correlate_isolated_frame(&[frame("Save  File — KWrite")], &[window()], 2),
            Some(7)
        );
    }
    #[test]
    fn exact_native_buffer_join_projects_gtk_shadow_without_guessing() {
        let f = KwinFrame {
            ordinal: 9,
            title: "Save GTK note".into(),
            size: (1255, 1001),
        };
        let w = json!({"token":4,"title":"Save GTK note","client":[0,0,1202.5,948.75],
            "buffer":[-26.25,-23.125,1255,1001.25],"minimized":false});
        assert_eq!(kwin_frame_client_offset(&f, &w), Some((-26.25, -23.125)));
        assert_eq!(
            correlate_isolated_frame(&[f], std::slice::from_ref(&w), 4),
            Some(9)
        );
        let bad = KwinFrame {
            ordinal: 9,
            title: "Save GTK note".into(),
            size: (1254, 1001),
        };
        assert_eq!(correlate_isolated_frame(&[bad], &[w], 4), None);
    }
    #[test]
    fn client_buffer_cross_matches_are_ambiguous() {
        let f = frame("Save File — KWrite");
        let w = window();
        let mut other = w.clone();
        other["token"] = json!(8);
        other["client"] = json!([0, 0, 800, 500]);
        other["buffer"] = json!([0, 0, 864, 540]);
        assert_eq!(correlate_isolated_frame(&[f], &[w, other], 2), None);
    }
    #[test]
    fn duplicate_accessible_frames_refuse_even_with_one_native_window() {
        assert_eq!(
            correlate_isolated_frame(
                &[frame("Save File — KWrite"), frame("Save File — KWrite")],
                &[window()],
                2
            ),
            None
        );
    }
    #[test]
    fn duplicate_native_windows_refuse_even_with_one_accessible_frame() {
        let mut other = window();
        other["token"] = json!(3);
        assert_eq!(
            correlate_isolated_frame(&[frame("Save File — KWrite")], &[window(), other], 2),
            None
        );
    }
    #[test]
    fn similar_title_or_nearest_geometry_is_not_a_match() {
        let mut w = window();
        w["client"][2] = json!(862.75);
        assert_eq!(
            correlate_isolated_frame(&[frame("Save File — KWrite")], &[w], 2),
            None
        );
        assert_eq!(
            correlate_isolated_frame(&[frame("Save File — KWrite 2")], &[window()], 2),
            None
        );
    }
    #[test]
    fn absent_or_minimized_native_target_refuses() {
        let mut w = window();
        w["minimized"] = json!(true);
        assert_eq!(
            correlate_isolated_frame(&[frame("Save File — KWrite")], &[w], 2),
            None
        );
        assert_eq!(
            correlate_isolated_frame(&[frame("Save File — KWrite")], &[window()], 3),
            None
        );
    }
}

#[cfg(test)]
mod kwin_control_role_tests {
    use super::kwin_control_role_supported;
    #[test]
    fn toolkit_button_names_share_admission_without_admitting_web_or_other_roles() {
        for role in [
            "push button",
            "button",
            "check box",
            "radio button",
            "entry",
            "text",
            "slider",
            "spin button",
            "spin box",
        ] {
            assert!(kwin_control_role_supported(role, false), "{role}");
            assert!(!kwin_control_role_supported(role, true), "{role}");
        }
        for role in [
            "menu item",
            "combo box",
            "list item",
            "label",
            "document web",
            "",
        ] {
            assert!(!kwin_control_role_supported(role, false), "{role}");
        }
    }
}

#[cfg(test)]
mod kwin_toolkit_geometry_tests {
    use super::kwin_toolkit_geometry_refusal as refusal;
    #[test]
    fn gtk4_and_unknown_gtk_versions_never_gain_geometry_authority() {
        for version in ["4.22.4", "4.0", "4.99.0"] {
            assert_eq!(refusal(" GTK ", version), Some("gtk4_geometry_unqualified"));
        }
        for version in ["", "unknown", "5.0"] {
            assert_eq!(refusal("gtk", version), Some("toolkit_geometry_unproven"));
        }
    }
    #[test]
    fn gtk3_and_other_toolkits_retain_existing_admission() {
        assert_eq!(refusal("GTK", "3.24.52"), None);
        assert_eq!(refusal("Qt", "6.11.0"), None);
    }
    #[test]
    fn corrected_gtk4_requires_exact_contract_and_keeps_per_widget_check() {
        use super::kwin_geometry_contract_policy as policy;
        assert_eq!(
            policy("GTK", "4.22.4", Some("widget-root-v1")),
            (None, true)
        );
        for marker in [
            None,
            Some(""),
            Some("widget-root-v2"),
            Some("widget-root-v1 "),
        ] {
            assert_eq!(
                policy("GTK", "4.22.4", marker),
                (Some("gtk4_geometry_unqualified"), false)
            );
        }
        assert_eq!(
            policy("GTK", "unknown", Some("widget-root-v1")),
            (Some("toolkit_geometry_unproven"), false)
        );
        assert_eq!(policy("Qt", "6.11.0", None), (None, false));
        assert_eq!(policy("GTK", "3.24.52", None), (None, false));
    }
}

#[cfg(test)]
mod kwin_descendant_scale_tests {
    use super::kwin_descendant_scale as scale;
    #[test]
    fn logical_descendants_keep_their_extents() {
        assert_eq!(
            scale((800, 600), &[(0, 30, 800, 570)], (10, 40, 50, 20)),
            Some(1.0)
        );
        assert_eq!(scale((800, 600), &[], (10, 40, 50, 20)), Some(1.0));
    }
    #[test]
    fn libreoffice_device_pixel_descendants_scale_down() {
        // Observed: LibreOffice Draw 1646x957 frame, panes 3292x1854 at y=60.
        let chain = [(0, 60, 3292, 0), (0, 60, 3292, 1854), (0, 60, 3292, 1854)];
        assert_eq!(scale((1646, 957), &chain, (0, 60, 79, 41)), Some(2.0));
    }
    #[test]
    fn inconsistent_geometry_refuses() {
        // Exceeds the frame but no pane proves an integer scale.
        assert_eq!(
            scale((1646, 957), &[(0, 60, 2500, 1200)], (0, 60, 79, 41)),
            None
        );
        // Element outside even the scaled frame.
        assert_eq!(
            scale((100, 100), &[(0, 0, 200, 200)], (500, 500, 10, 10)),
            None
        );
        assert_eq!(scale((0, 0), &[], (0, 0, 1, 1)), None);
    }
}
