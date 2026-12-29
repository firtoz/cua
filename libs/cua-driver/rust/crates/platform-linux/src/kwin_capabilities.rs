// SPDX-License-Identifier: MIT

//! The input profile admits every tool; the observation profile stays read-only.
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

/// Observation-only pilot policy is enforced before session/provider mutation.
fn session_profile_refusal(profile: Option<&str>, tool: &str) -> Option<&'static str> {
    match profile {
        None | Some("") => None,
        Some("main-v1") if matches!(tool, "list_windows" | "get_window_state") => None,
        Some("main-v1") => Some("main_observation_only"),
        // The owner chose the full tool surface for the input profile.
        // Pointer and key tools still go through the KWin route and its grant.
        // The packed surface that builds its own `apps` and `computer` stays
        // closed: it hasn't been qualified on that route.
        Some("main-input-v1")
            if cfg!(target_os = "linux") && !matches!(tool, "apps" | "computer") =>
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
    fn main_input_admits_every_tool() {
        for tool in [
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
    fn main_input_keeps_the_packed_surface_closed() {
        for tool in ["apps", "computer"] {
            assert_eq!(
                session_profile_refusal(Some("main-input-v1"), tool),
                Some("main_input_tool_unavailable")
            );
        }
    }
    #[test]
    fn main_profile_refuses_lifecycle_and_input_before_dispatch() {
        for tool in [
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
