// SPDX-License-Identifier: MIT

//! The observation profile stays read-only. Input must respect seat ownership.
//! A request for the earlier nested experiment must never fall through to stock
//! Linux dispatch.
use async_trait::async_trait;
use cua_driver_core::{window_control::Refusal, wire::RuntimeToolPolicy};
use serde_json::{json, Value};

pub fn requested() -> bool {
    std::env::var("CUA_KWIN_MVP_NESTED").as_deref() == Ok("1")
        || std::env::var_os("CUA_KWIN_SESSION_PROFILE").is_some_and(|value| !value.is_empty())
}

fn narrow_input_claims(name: &str, caps: &mut Vec<Value>) {
    caps.retain(|cap| {
        let cap = cap.as_str().unwrap_or("");
        cap != "input.delivery_mode"
            && !cap.contains("terminal_safe")
            && !(matches!(
                name,
                "type_text" | "press_key" | "hotkey" | "scroll" | "drag"
            ) && cap == "accessibility.element_tokens")
    });
}

// The generic Linux hints describe X11 and portal delivery. The private
// compositor route only accepts input to the granted window.
fn describe_controlled_input(name: &str, tool: &mut Value) {
    if name == "window_control" {
        let details = tool["description"].as_str().unwrap_or_default();
        tool["description"] = json!(format!(
            "Acquire with task_handoff:true and a named session. Reuse that session for every call. {details}"
        ));
        return;
    }
    let details = match name {
        "drag" => "Hold the left button along one path in a controlled window. Give path as [[x,y],...] including press and release, or use from_x/from_y/to_x/to_y. For several strokes in the same view, send one run_steps with a single fresh capture_id and one drag per stroke.",
        "click" => "Click a controlled window. Use count 2 for a left double-click or button right for a single context click. Locate controls with a fresh element_token or use x/y from the window image and its capture_id. Observe again after opening a menu or changing tools.",
        "hover" => "Move the agent pointer to x/y in the controlled window's fresh screenshot with its capture_id.",
        "scroll" => "Scroll at x/y in the controlled window's fresh screenshot with its capture_id.",
        "press_key" => "Send a key or shortcut to the controlled window, for example key \"ctrl+s\". Omit capture_id. To change focus, click the field first.",
        "type_text" => "Type into the focused field of the controlled window. Click the field first if needed. Omit capture_id.",
        _ => return,
    };
    tool["description"] = json!(details);
    let props = &mut tool["inputSchema"]["properties"];
    for (key, value, hint) in [
        ("scope", "window", "Use the controlled window."),
        (
            "coordinate_frame",
            "window",
            "Use window screenshot coordinates.",
        ),
        ("delivery_mode", "background", "Use the agent seat."),
    ] {
        if let Some(field) = props.get_mut(key) {
            field["enum"] = json!([value]);
            field["description"] = json!(hint);
        }
    }
    props["pid"]["description"] = json!("Process ID from list_windows.");
    props["window_id"]["description"] = json!("Window ID from the same list_windows row.");
    if let Some(target) = props.get_mut("target") {
        target["description"] = json!("Exact window target instead of flat pid and window_id.");
        target["properties"]["kind"]["enum"] = json!(["window"]);
    }
    if matches!(name, "press_key" | "type_text") {
        // kwin_mvp::input::keyboard targets the window. A focus click
        // consumes its own capture and cannot be part of a keyboard action.
        let fields = props.as_object_mut().unwrap();
        for field in [
            "x",
            "y",
            "coordinate_frame",
            "coordinate_space",
            "capture_id",
            "element_token",
        ] {
            fields.remove(field);
        }
        if let Some(delay) = fields.get_mut("delay_ms") {
            delay["maximum"] = json!(0);
            delay["description"] = json!("Only unpaced text is supported.");
        }
    } else if name == "drag" {
        props["button"]["enum"] = json!(["left"]);
        props.as_object_mut().unwrap().remove("modifier");
        props["from_x"]["description"] = json!("Start X in window screenshot pixels.");
        props["duration_ms"]["maximum"] = json!(5000);
        props["duration_ms"]["description"] = json!("Default 500 ms. A two-point drag takes 0–2000 ms. Longer paths need at least 1 ms per segment and at most 5000 ms total.");
        props["steps"]["maximum"] = json!(100);
        props["steps"]["description"] =
            json!("Steps for a straight drag. A curve follows each supplied point.");
    } else if name == "click" {
        props["button"]["enum"] = json!(["left", "right"]);
        props["count"]["maximum"] = json!(2);
        props.as_object_mut().unwrap().remove("hold");
    }
}

/// Observation-only pilot policy is enforced before session/provider mutation.
fn session_profile_refusal(profile: Option<&str>, tool: &str) -> Option<&'static str> {
    match profile {
        None | Some("") => None,
        Some("main-v1") if matches!(tool, "list_windows" | "get_window_state") => None,
        Some("main-v1") => Some("main_observation_only"),
        // The packed tools build their own inventory. Direct AT-SPI tab
        // selection bypasses the reserved seat. Use a controlled click instead.
        Some("main-input-v1")
            if cfg!(target_os = "linux")
                && !matches!(tool, "apps" | "computer" | "select_browser_tab") =>
        {
            None
        }
        Some("main-input-v1") => Some("main_input_tool_unavailable"),
        Some(_) => Some("unsupported_session_profile"),
    }
}

fn profile_name(value: Option<&std::ffi::OsStr>) -> &'static str {
    match value.and_then(std::ffi::OsStr::to_str) {
        Some("main-v1") => "main-v1",
        Some("main-input-v1") => "main-input-v1",
        _ => "<unavailable>",
    }
}

fn profile() -> &'static str {
    profile_name(std::env::var_os("CUA_KWIN_SESSION_PROFILE").as_deref())
}

fn refused(name: &str, code: &str, detail: &str) -> Refusal {
    Refusal::reported(
        format!("{code}: {detail}"),
        json!({"code":code,"tool":name,"effect":"refused","backend":"kwin_main","detail":detail}),
    )
}

pub struct KwinRuntimePolicy(&'static str);

impl KwinRuntimePolicy {
    pub fn selected() -> Self {
        Self(profile())
    }

    // A changed or removed profile cannot widen the original inventory or
    // cause the registry to dispatch to an unrelated desktop-wide backend.
    fn active(&self, current: &'static str) -> &'static str {
        if self.0 == current {
            current
        } else {
            "<unavailable>"
        }
    }
}

#[async_trait]
impl RuntimeToolPolicy for KwinRuntimePolicy {
    fn public_tool_refusal(&self, name: &str) -> Option<&'static str> {
        session_profile_refusal(Some(self.active(profile())), name)
    }

    fn describe_tool(&self, definition: &mut Value) {
        let name = definition["name"].as_str().unwrap_or("").to_string();
        let selected = self.active(profile());
        let available =
            cfg!(feature = "kwin-mvp") && session_profile_refusal(Some(selected), &name).is_none();
        definition["backend_support"] = json!({
            "backend":"kwin_main","profile":selected,"feature_compiled":cfg!(feature="kwin-mvp"),
            "availability_requires_live_prerequisites":true,
            "classification":if available {"requires_native_admission"} else {"unavailable"}
        });
        if !available {
            definition["capabilities"] = json!([]);
        } else if let Some(caps) = definition["capabilities"].as_array_mut() {
            narrow_input_claims(&name, caps);
        }
        if available && selected == "main-input-v1" {
            describe_controlled_input(&name, definition);
        }
    }

    async fn admit(&self, name: &str, args: &Value) -> Option<Refusal> {
        let selected = self.active(profile());
        // Internal transport lifecycle operations can still retire a session
        // after revocation. These are never public profile tools.
        if matches!(name, "start_session" | "end_session")
            && matches!(selected, "main-input-v1" | "main-v1")
        {
            return None;
        }
        if let Some(code) = session_profile_refusal(Some(selected), name) {
            return Some(refused(
                name,
                code,
                "Tool unavailable in the selected KDE profile",
            ));
        }
        if name == "window_control"
            && args["operation"] == "acquire"
            && args["task_handoff"] != true
        {
            return Some(refused(
                name,
                "main_input_task_required",
                "Main input requires explicit task_handoff",
            ));
        }
        let code = if selected == "main-v1" {
            "main_runtime_unavailable"
        } else {
            "main_input_runtime_unavailable"
        };
        #[cfg(feature = "kwin-mvp")]
        {
            crate::wayland::kwin_mvp::validate_main_runtime()
                .await
                .err()
                .map(|error| refused(name, code, &error.to_string()))
        }
        #[cfg(not(feature = "kwin-mvp"))]
        Some(refused(name, code, "Native feature unavailable"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controlled_keyboard_actions_only_offer_window_input() {
        use cua_driver_contract::Platform;
        use cua_driver_core::wire::Operation;

        for op in [Operation::PressKey, Operation::TypeText] {
            let name = op.name();
            let mut tool = op.definition(Platform::Linux).to_list_entry();
            assert!(tool["inputSchema"]["properties"]["capture_id"].is_object());
            describe_controlled_input(name, &mut tool);
            let props = &tool["inputSchema"]["properties"];
            assert_eq!(props["scope"]["enum"], json!(["window"]));
            assert_eq!(props["delivery_mode"]["enum"], json!(["background"]));
            assert_eq!(
                props["target"]["properties"]["kind"]["enum"],
                json!(["window"])
            );
            assert!(props.get("ui_tree_revision").is_some());
            for key in [
                "capture_id",
                "coordinate_space",
                "coordinate_frame",
                "element_token",
                "x",
                "y",
            ] {
                assert!(props.get(key).is_none(), "{name}.{key}");
            }
            if name == "press_key" {
                assert_eq!(props["key"]["type"], "string");
                assert_eq!(props["modifiers"]["type"], "array");
                assert!(props.get("delay_ms").is_none());
            } else {
                assert_eq!(props["text"]["type"], "string");
                assert_eq!(props["delay_ms"]["maximum"], 0);
            }
        }
    }

    #[test]
    fn malformed_selection_never_enables_a_requested_private_route() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        for value in [
            None,
            Some(OsStr::new("")),
            Some(OsStr::new("other")),
            Some(OsStr::from_bytes(b"main-v1\xff")),
        ] {
            let selected = profile_name(value);
            assert_eq!(selected, "<unavailable>");
            assert_eq!(
                session_profile_refusal(Some(selected), "list_windows"),
                Some("unsupported_session_profile")
            );
        }
    }
    #[test]
    fn selected_profile_cannot_be_swapped_or_dropped() {
        for (initial, count) in [("main-v1", 2), ("main-input-v1", 14), ("<unavailable>", 0)] {
            let policy = KwinRuntimePolicy(initial);
            for current in ["main-v1", "main-input-v1", "<unavailable>"] {
                let effective = policy.active(current);
                let listed = [
                    "list_windows",
                    "get_window_state",
                    "window_control",
                    "click",
                    "press_key",
                    "type_text",
                    "clipboard_read",
                    "clipboard_write",
                    "open_app",
                    "start_session",
                    "end_session",
                    "drag",
                    "run",
                    "future_tool",
                ]
                .into_iter()
                .filter(|name| session_profile_refusal(Some(effective), name).is_none())
                .count();
                assert_eq!(listed, if current == initial { count } else { 0 });
            }
        }
    }

    #[test]
    fn no_legacy_nested_fallback() {
        for name in [
            "click",
            "get_window_state",
            "browser_type",
            "open_app",
            "future_tool",
        ] {
            assert_eq!(
                session_profile_refusal(Some("<unavailable>"), name),
                Some("unsupported_session_profile")
            );
        }
    }
}

#[cfg(test)]
mod main_profile_policy_tests {
    use super::*;
    #[test]
    fn main_input_allows_window_tools_and_read_only_context() {
        for tool in [
            "browser_window_tabs",
            "active_context",
            "screen_lock",
            "list_windows",
            "get_window_state",
            "click",
            "drag",
            "scroll",
            "set_value",
            "invoke_menu",
            "launch_app",
            "kill_app",
            "set_config",
            "start_session",
            "get_desktop_state",
            "run_script",
        ] {
            assert_eq!(
                session_profile_refusal(Some("main-input-v1"), tool),
                if cfg!(target_os = "linux") {
                    None
                } else {
                    Some("main_input_tool_unavailable")
                }
            );
        }
    }
    #[test]
    fn main_input_keeps_uncontrolled_routes_closed() {
        for tool in ["apps", "computer", "select_browser_tab"] {
            assert_eq!(
                session_profile_refusal(Some("main-input-v1"), tool),
                Some("main_input_tool_unavailable")
            );
            assert_eq!(session_profile_refusal(None, tool), None);
        }
    }
    #[test]
    fn main_profile_refuses_lifecycle_and_input_before_dispatch() {
        for tool in [
            "active_context",
            "screen_lock",
            "browser_window_tabs",
            "select_browser_tab",
            "window_control",
            "click",
            "press_key",
            "type_text",
            "clipboard_read",
            "clipboard_write",
            "kill_app",
            "launch_app",
            "set_config",
            "run",
            "unknown",
        ] {
            assert_eq!(
                session_profile_refusal(Some("main-v1"), tool),
                Some("main_observation_only")
            );
        }
        for tool in ["list_windows", "get_window_state"] {
            assert_eq!(session_profile_refusal(Some("main-v1"), tool), None);
        }
        assert_eq!(session_profile_refusal(None, "click"), None);
        assert_eq!(session_profile_refusal(Some(""), "window_control"), None);
        assert_eq!(
            session_profile_refusal(Some("foreign"), "list_windows"),
            Some("unsupported_session_profile")
        );
    }
}
