// SPDX-License-Identifier: MIT

//! Explicit window-control lifecycle. Native backends supply the grant; shared
//! admission uses the authenticated lifecycle, never a caller-selected label.
use crate::{
    command::Call,
    protocol::ToolResult,
    wire::{ToolDef, Wire},
};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::sync::Arc;

/// Optional compositor evidence for one window read. A binding is created
/// before the two arms start and validated after both have returned. It
/// receives only the handles which the caller is actually going to see.
pub trait WindowBinding: Send + Sync {
    fn validate(&self, pictured: bool) -> Result<WindowContext, crate::os::Refusal>;
    fn publish(
        &self,
        owner: Option<&str>,
        image: Option<(&str, (u32, u32))>,
        snapshot: Option<u32>,
    );
}

pub struct WindowContext {
    pub control: (&'static str, Value),
    pub dialogs: Vec<Value>,
    pub popups: Vec<Value>,
    pub targeting_refusal: Option<&'static str>,
}

/// A platform-specific response to a lifecycle, inventory or clipboard request.
/// Only the wire layer constructs protocol results. Input uses os::Sent instead.
#[derive(Debug)]
pub struct Answer {
    summary: String,
    data: Value,
}

impl Answer {
    pub fn new(summary: impl Into<String>, data: Value) -> Self {
        Self {
            summary: summary.into(),
            data,
        }
    }
}

#[derive(Debug)]
pub struct Refusal(Answer);

impl Refusal {
    pub fn reported(summary: impl Into<String>, data: Value) -> Self {
        Self(Answer::new(summary, data))
    }
}

impl From<Refusal> for ToolResult {
    fn from(error: Refusal) -> Self {
        ToolResult::error(error.0.summary).with_structured(error.0.data)
    }
}

pub type Response = Result<Answer, Refusal>;

pub(crate) fn render(answer: Response) -> ToolResult {
    match answer {
        Ok(value) => ToolResult::text(value.summary).with_structured(value.data),
        Err(error) => error.into(),
    }
}

/// Install a desktop-specific inventory or launch operation behind Wire's
/// normal permission and session gates.
pub fn register_operation<F, R>(wire: &mut Wire, def: ToolDef, handler: F)
where
    F: Fn(Value) -> R + Send + Sync + 'static,
    R: std::future::Future<Output = Response> + Send + 'static,
{
    wire.register_call_handler(def, move |_, args, _| {
        let result = handler(args);
        async move { render(result.await) }
    });
}

#[async_trait]
pub trait WindowControlBackend: Send + Sync {
    async fn invoke(&self, session: &str, args: &Value) -> Response;
}

pub fn refusal(code: &str, message: &str) -> Refusal {
    Refusal::reported(message, json!({"code":code,"effect":"refused"}))
}

pub fn admitted_session(call: &Call) -> Result<String, Refusal> {
    let session = call
        .session()
        .ok_or_else(|| refusal("session_unavailable", "Authenticated lifecycle required"))?;
    let owner = call
        .transport()
        .ok_or_else(|| refusal("session_unavailable", "Authenticated transport required"))?;
    let snapshot = crate::session::session_snapshot(session, owner, std::time::Duration::ZERO)
        .ok_or_else(|| refusal("session_unavailable", "Admitted lifecycle required"))?;
    if snapshot.ending {
        return Err(refusal("session_unavailable", "Lifecycle is ending"));
    }
    Ok(session.to_owned())
}

/// Shared finite acquisition-wait budget. Adapters retry only native busy states;
/// user blocks, identity loss and lifecycle endings are terminal, never replayed.
pub fn handoff_retry_delay(
    wait_ms: u64,
    elapsed_ms: u64,
    retryable: bool,
) -> Option<std::time::Duration> {
    if !retryable || elapsed_ms >= wait_ms {
        return None;
    }
    Some(std::time::Duration::from_millis(
        (wait_ms - elapsed_ms).min(100),
    ))
}

pub fn register(wire: &mut Wire, backend: Arc<dyn WindowControlBackend>) {
    let def = ToolDef {
            name: "window_control".into(),
            description: "Experimental explicit window-control reservation: acquire, inspect status, or release for this authenticated session. Support is backend-specific; unsupported backends refuse. On KWin a reservation is shared by default: the user can keep clicking and typing in the window, and actions wait briefly while they do. If an action reports user_active nothing was sent; observe and try again. Focus and selection inside the app are common to both, so observe after the user acts. sharing:\"exclusive\" blocks the user's input to the window instead. The answer's control.sharing says which applies; X11 windows, portal dialogs and apps that support one pointer only are always exclusive. Copy, paste and the clipboard tools use the agent's own private clipboard, which is kept between windows; clipboard:\"user\" reaches the user's. control.clipboard_supported is false while the app itself holds the user's clipboard or selection: copy and paste are refused there, so do not paste from its menus or toolbar either. User takeover ends the input grant; stop actions. Optional cooperative KWin task_handoff preserves a paused task: only user Resume authorizes a fresh acquire, and Stop task cancels it. Without handoff, KWin reacquisition stays blocked until user Allow agent. There is no tool to clear either user block. Optional allow_focus_transfer explicitly permits detaching idle primary keyboard focus where supported; held input, menus, composition and gestures still block. wait_ms bounds waiting for native input to finish; timeout does not grant control. Unsupported adapters refuse these options. Acquire invalidates older screenshots; observe again before acting. A grant can span a whole task up to five minutes; release after verification. Grants expire, and are never renewed automatically.".into(),
            input_schema: json!({"type":"object","required":["operation","pid","window_id"],"properties":{
                "operation":{"type":"string","enum":["acquire","status","release"]},
                "pid":{"type":"integer","minimum":1,"maximum":4294967295u64},
                "window_id":{"type":"integer","minimum":1},
                "ttl_ms":{"type":"integer","minimum":250,"maximum":300000,"default":10000},
                "experimental_input_filter":{"type":"boolean","default":true,"description":"Deprecated compatibility field with no effect; use sharing."},
                "task_handoff":{"type":"boolean","default":false,"description":"Opt in to cooperative task pause/resume UI where supported. Currently experimental KWin only; other backends may refuse. Take over pauses input; wait for explicit user Resume, then acquire a new grant and observe again. The caller must preserve task progress and stop on cancellation/disconnect."},
                "allow_focus_transfer":{"type":"boolean","default":false,"description":"Explicitly hand back an idle focused target. KWin only; never cancels held input, a menu or IME composition."},
                "wait_ms":{"type":"integer","minimum":0,"maximum":5000,"default":0,"description":"Bounded wait for native acquisition blockers, not user takeover permission. No synthetic release or drop; observe after acquiring."},
                "sharing":{"type":"string","enum":["shared","exclusive"],"description":"Whether the user keeps using the window. Omit to use the saved window_sharing setting (shared by default)."},
                "session":crate::tool_schema::session_schema()
            },"additionalProperties":false}),
            read_only:false, destructive:false, idempotent:false, open_world:false,
    };
    wire.register_call_handler(def, move |call, args, _| {
        let backend = backend.clone();
        async move { render(invoke(&call, &args, &*backend).await) }
    });
}

async fn invoke(call: &Call, args: &Value, backend: &dyn WindowControlBackend) -> Response {
    if !matches!(
        args["operation"].as_str(),
        Some("acquire" | "status" | "release")
    ) || !args["pid"]
        .as_u64()
        .is_some_and(|pid| pid > 0 && pid <= u32::MAX as u64)
        || !args["window_id"].as_u64().is_some_and(|id| id > 0)
        || args
            .get("ttl_ms")
            .is_some_and(|v| !v.as_u64().is_some_and(|v| (250..=300000).contains(&v)))
        || args
            .get("sharing")
            .is_some_and(|v| !matches!(v.as_str(), Some("shared" | "exclusive")))
        || args.get("task_handoff").is_some_and(|v| !v.is_boolean())
        || args
            .get("allow_focus_transfer")
            .is_some_and(|v| !v.is_boolean())
        || args
            .get("wait_ms")
            .is_some_and(|v| !v.as_u64().is_some_and(|ms| ms <= 5000))
        || args
            .get("experimental_input_filter")
            .is_some_and(|v| !v.is_boolean())
    {
        return Err(refusal(
            "invalid_arguments",
            "Invalid window control operation, target, TTL or filter option",
        ));
    }
    let session = admitted_session(call)?;
    backend.invoke(&session, args).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finite_handoff_wait_has_no_retry_after_deadline_or_terminal_refusal() {
        assert_eq!(
            handoff_retry_delay(500, 0, true),
            Some(std::time::Duration::from_millis(100))
        );
        assert_eq!(
            handoff_retry_delay(500, 475, true),
            Some(std::time::Duration::from_millis(25))
        );
        assert_eq!(handoff_retry_delay(500, 500, true), None);
        assert_eq!(handoff_retry_delay(500, 501, true), None);
        assert_eq!(handoff_retry_delay(500, 0, false), None);
        assert_eq!(handoff_retry_delay(0, 0, true), None);
    }
    struct EchoBackend;
    #[async_trait]
    impl WindowControlBackend for EchoBackend {
        async fn invoke(&self, _: &str, args: &Value) -> Response {
            Ok(Answer::new("accepted", json!({"ttl_ms":args["ttl_ms"]})))
        }
    }
    #[tokio::test]
    async fn bounded_task_ttl_admission() {
        let mut wire = Wire::new();
        register(&mut wire, Arc::new(EchoBackend));
        for (ttl, ok) in [
            (250u64, true),
            (30000, true),
            (300000, true),
            (249, false),
            (300001, false),
            (u64::MAX, false),
        ] {
            let result=wire.invoke_transport("window_control",json!({"operation":"acquire","pid":1,"window_id":1,"ttl_ms":ttl,"session":"ttl"}),Some("test-a")).await;
            if ok {
                assert_eq!(result.structured_content.unwrap()["ttl_ms"], ttl);
            } else {
                assert_eq!(
                    result.structured_content.unwrap()["code"],
                    "invalid_arguments"
                );
            }
        }
    }

    #[tokio::test]
    async fn unavailable_backend_and_foreign_owner_fail_closed() {
        let mut wire = Wire::new();
        let args = json!({"operation":"acquire","pid":1,"window_id":1,"session":"target"});
        assert!(!wire.is_known_tool("window_control"));
        register(&mut wire, Arc::new(EchoBackend));
        assert_ne!(
            wire.invoke_transport("window_control", args.clone(), Some("test-a"))
                .await
                .is_error,
            Some(true)
        );
        assert_eq!(
            wire.invoke_transport("window_control", args, Some("test-b"))
                .await
                .is_error,
            Some(true)
        );
        assert_eq!(
            crate::wire::risk_metadata_json("window_control")["class"],
            "r1"
        );
    }
}
