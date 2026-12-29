// SPDX-License-Identifier: MIT

//! Session-owned native connections. Each input still uses its own connection.
use super::{json, proxy_at, state, Value};
#[path = "clipboard_image.rs"]
mod clipboard_image;
use cua_driver_core::{
    window_control::{admitted_session, refusal, WindowControlBackend},
    window_control::{Answer, Refusal},
};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};

#[derive(Default)]
struct Lease {
    connection: Option<zbus::Connection>,
    binding: Value,
    /// Names this session's clipboard to the compositor across reservations.
    clipboard_key: Option<uuid::Uuid>,
}
// A competing fresh client may win the same free endpoint between
// ListAgentContexts and AcquireControl. Only a definitive rejection for
// another target permits one new selection. Never retry an uncertain send,
// a resume, a same-window conflict, user activity or client isolation.
fn contended(answer: &Value, target: &Value) -> bool {
    let owner = &answer["control"]["target"];
    answer["code"] == "already_owned"
        && answer["control"]["active"] == true
        && owner.as_str().is_some_and(|id| !id.is_empty())
        && *owner != target["id"]
        && *owner != target["control_root"]
}

fn lease_endpoint(binding: &Value) -> &str {
    binding["agent_endpoint"]
        .as_str()
        .unwrap_or("/org/cua/KWinMvp")
}
fn owner_target_matches(binding: &Value, args: &Value, snapshot: &Value) -> bool {
    binding["pid"] == args["pid"]
        && (binding["token"] == args["window_id"]
            || snapshot["windows"].as_array().is_some_and(|ws| {
                ws.iter().any(|w| {
                    w["token"] == args["window_id"]
                        && w["pid"] == args["pid"]
                        && (w["popup"] == true || w["modal"] == true || w["transient"] == true)
                        && w["control_root"] == binding["id"]
                })
            }))
}
// After dispatch, cancellation or reply loss cannot establish what the native
// helper applied. Retire the stable owner connection rather than reuse a grant
// with potentially divergent configuration. Entries stay to prohibit fallback.
struct PendingNativeMutation<'a> {
    lease: &'a mut Lease,
    pending: Arc<AtomicBool>,
}
impl Drop for PendingNativeMutation<'_> {
    fn drop(&mut self) {
        if self.pending.load(Ordering::SeqCst) {
            self.lease.connection = None;
            self.lease.binding["control_token"] = Value::Null;
        }
    }
}
#[derive(Default)]
pub struct Controls {
    // Entries remain after revoke/release until lifecycle cleanup. Their
    // presence prevents a fresh capture or call from reverting to legacy input.
    sessions: Mutex<HashMap<String, Arc<tokio::sync::Mutex<Lease>>>>,
}
impl Controls {
    pub fn cleanup_session(&self, session: &str) {
        self.sessions.lock().unwrap().remove(session);
    }
    fn existing(&self, session: &str) -> Option<Arc<tokio::sync::Mutex<Lease>>> {
        self.sessions.lock().unwrap().get(session).cloned()
    }
    /// Synchronous lifecycle telemetry seam. Read the native render predicate
    /// against this owner's existing lease, never the synthetic overlay.
    /// A separate runtime avoids nesting block_on inside a tool's Tokio runtime.
    pub fn cursor_visible(&self, session: &str) -> bool {
        let Some(entry) = self.existing(session) else {
            return false;
        };
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()?;
            rt.block_on(async {
                tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    let lease = entry.lock().await;
                    lease.connection.as_ref()?;
                    // The serving runtime can be synchronously waiting on this
                    // reader. Keep D-Bus I/O on the worker runtime as well.
                    let connection = super::runtime::connection().await.ok()?;
                    let p = proxy_at(&connection, lease_endpoint(&lease.binding))
                        .await
                        .ok()?;
                    let snapshot = state(&p).await.ok()?;
                    if !owned_cursor_live(&lease.binding, &snapshot) {
                        return None;
                    }
                    Some(
                        snapshot["agent_cursor_visible"].as_bool()?
                            && snapshot["agent_cursor_enabled"].as_bool().unwrap_or(true),
                    )
                })
                .await
                .ok()
                .flatten()
            })
        })
        .join()
        .ok()
        .flatten()
        .unwrap_or(false)
    }

    pub async fn ensure_owner(
        &self,
        call: &cua_driver_core::command::Call,
        snapshot: &Value,
    ) -> anyhow::Result<()> {
        let session = admitted_session(call)
            .map_err(|_| anyhow::anyhow!("window_control_session_unavailable"))?;
        let entry = self
            .existing(&session)
            .ok_or_else(|| anyhow::anyhow!("window_control_not_acquired"))?;
        let lease = entry.lock().await;
        anyhow::ensure!(
            owned_cursor_live(&lease.binding, snapshot),
            "window_control_revoked"
        );
        Ok(())
    }
    pub async fn authorize_action(
        &self,
        call: &cua_driver_core::command::Call,
        args: &Value,
        peer: &zbus::Connection,
        snapshot: &Value,
    ) -> anyhow::Result<Option<String>> {
        let session = admitted_session(call)
            .map_err(|_| anyhow::anyhow!("window_control_session_unavailable"))?;
        let Some(entry) = self.existing(&session) else {
            return Ok(None);
        };
        let mut lease = entry.lock().await;
        // A snapshot of another context is not evidence that this lease ended.
        // Reject the requested target before any retirement of the owner connection.
        anyhow::ensure!(
            owner_target_matches(&lease.binding, args, snapshot),
            "window_control_target_mismatch: release or explicitly acquire the intended target"
        );
        let matches = lease.connection.is_some() && owned_cursor_live(&lease.binding, snapshot);
        if !matches {
            // Keep the original secret/connection only for this cooperative task.
            // Input stays refused throughout takeover; it cannot resume by replay.
            if lease.binding["task_handoff"] != true
                || snapshot["control"]["task"]["id"] != lease.binding["task_id"]
            {
                lease.connection = None;
                lease.binding["control_token"] = Value::Null;
            }
            anyhow::bail!("window_control_revoked: control ended; wait for explicit user Resume, acquire, and observe again");
        }
        let conn = lease.connection.as_ref().unwrap();
        let p = proxy_at(conn, lease_endpoint(&lease.binding)).await?;
        let mut request = lease.binding.clone();
        request["peer"] = json!(peer
            .unique_name()
            .ok_or_else(|| anyhow::anyhow!("missing action connection identity"))?
            .as_str());
        let raw: String = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            p.call("AuthorizeControlAction", &(request.to_string(),)),
        )
        .await??;
        let answer: Value = serde_json::from_str(&raw)?;
        if answer["code"] != "authorized" {
            drop(p);
            if lease.binding["task_handoff"] != true {
                lease.connection = None;
                lease.binding["control_token"] = Value::Null;
            }
            anyhow::bail!("window_control_revoked: action authorization refused; observe control status before continuing");
        }
        Ok(Some(
            answer["action_token"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("missing action authorization"))?
                .to_owned(),
        ))
    }
}

#[async_trait::async_trait]
impl cua_driver_core::clipboard::SessionClipboardRoute for Controls {
    async fn invoke(&self, session: &str, name: &str, args: &Value) -> Result<Answer, Refusal> {
        if !super::enabled() {
            return Err(refusal(
                "kwin_runtime_unavailable",
                "Private clipboard runtime is not selected; no system fallback",
            ));
        }
        let Some(entry) = self.existing(session) else {
            return Err(refusal(
                "window_control_not_acquired",
                "Acquire a reservation before accessing the private clipboard",
            ));
        };
        let writing = name == "clipboard_write";
        let users = args["clipboard"] == "user";
        let image_write = writing && args["image_path"].is_string();
        let file_write = writing && args["file_path"].is_string();
        let pending = Arc::new(AtomicBool::new(false));
        let call = async {
            let mut lease = entry.lock().await;
            let connection = lease
                .connection
                .clone()
                .ok_or_else(|| anyhow::anyhow!("window_control_revoked"))?;
            let p = proxy_at(&connection, lease_endpoint(&lease.binding)).await?;
            let snapshot = state(&p).await?;
            anyhow::ensure!(
                owned_cursor_live(&lease.binding, &snapshot),
                "window_control_revoked"
            );
            anyhow::ensure!(
                snapshot["native_clipboard"] == 1,
                "clipboard_route_unavailable"
            );
            let mut request = lease.binding.clone();
            request["operation"] = json!(if writing { "write" } else { "read" });
            request["include_text"] = args["include_text"].clone();
            anyhow::ensure!(
                !users || snapshot["native_agent_clipboard"] == 1,
                "clipboard_user_unsupported"
            );
            request["clipboard"] = json!(if users { "user" } else { "agent" });
            if file_write {
                anyhow::ensure!(
                    snapshot["native_file_clipboard"] == 1,
                    "clipboard_format_unavailable"
                );
                let path = args["file_path"].as_str().unwrap().to_owned();
                let uri = tokio::task::spawn_blocking(move || clipboard_image::file_url(&path))
                    .await
                    .map_err(|_| anyhow::anyhow!("clipboard_file_unavailable"))?
                    .map_err(|_| anyhow::anyhow!("clipboard_file_unavailable"))?;
                let after = state(&p).await?;
                anyhow::ensure!(
                    owned_cursor_live(&lease.binding, &after),
                    "window_control_revoked"
                );
                request["file_url"] = json!(uri);
            } else if image_write {
                // Check authority/feature before reading even an approved file.
                anyhow::ensure!(
                    snapshot["native_image_clipboard"] == 1,
                    "clipboard_format_unavailable"
                );
                let path = args["image_path"].as_str().unwrap().to_owned();
                let png = tokio::task::spawn_blocking(move || clipboard_image::prepare(&path))
                    .await
                    .map_err(|_| anyhow::anyhow!("clipboard_image_unavailable"))?
                    .map_err(|_| anyhow::anyhow!("clipboard_image_unavailable"))?;
                let after = state(&p).await?;
                anyhow::ensure!(
                    owned_cursor_live(&lease.binding, &after),
                    "window_control_revoked"
                );
                use base64::Engine;
                request["image_png"] =
                    json!(base64::engine::general_purpose::STANDARD.encode(png.as_slice()));
            } else {
                request["text"] = args["text"].clone();
            }
            if writing {
                pending.store(true, Ordering::SeqCst);
            }
            let _guard = PendingNativeMutation {
                lease: &mut lease,
                pending: pending.clone(),
            };
            let raw: String = p.call("Clipboard", &(request.to_string(),)).await?;
            let result: Value = serde_json::from_str(&raw)?;
            let code = result["code"]
                .as_str()
                .unwrap_or("clipboard_route_unavailable");
            if code != "clipboard_read" && code != "clipboard_written" {
                if [
                    "window_control_revoked",
                    "clipboard_route_unavailable",
                    "clipboard_format_unavailable",
                    "clipboard_text_unavailable",
                    "clipboard_image_unavailable",
                    "clipboard_file_unavailable",
                    "clipboard_invalid_request",
                    "clipboard_secret",
                    "clipboard_copy_interrupted",
                ]
                .contains(&code)
                {
                    pending.store(false, Ordering::SeqCst);
                }
                anyhow::bail!("{}", code);
            }
            if writing {
                anyhow::ensure!(code == "clipboard_written", "clipboard_write_unknown");
                let expected = if file_write {
                    json!(["text/uri-list"])
                } else if image_write {
                    json!(["image/png"])
                } else {
                    json!(["text/plain;charset=utf-8", "text/plain"])
                };
                anyhow::ensure!(result["types"] == expected, "clipboard_write_unknown");
                anyhow::ensure!(
                    if file_write {
                        result["written_type"] == "file_url"
                    } else if image_write {
                        result["written_type"] == "image"
                    } else {
                        result["written_type"].is_null() || result["written_type"] == "text"
                    },
                    "clipboard_write_unknown"
                );
                pending.store(false, Ordering::SeqCst);
            }
            Ok::<_, anyhow::Error>(result)
        };
        let native = match tokio::time::timeout(std::time::Duration::from_secs(3), call).await {
            Ok(Ok(value)) => value,
            Ok(Err(error)) => {
                if pending.load(Ordering::SeqCst) {
                    return Err(clipboard_write_unknown());
                }
                let code = error.to_string();
                let allowed = [
                    "window_control_revoked",
                    "clipboard_route_unavailable",
                    "clipboard_format_unavailable",
                    "clipboard_text_unavailable",
                    "clipboard_image_unavailable",
                    "clipboard_file_unavailable",
                    "clipboard_read_unavailable",
                    "clipboard_changed",
                    "clipboard_invalid_request",
                    "clipboard_user_unsupported",
                    "clipboard_secret",
                    "clipboard_copy_interrupted",
                ];
                return Err(refusal(
                    if allowed.contains(&code.as_str()) {
                        &code
                    } else {
                        "clipboard_route_unavailable"
                    },
                    match code.as_str() {
                        "clipboard_secret" => "The user's clipboard holds a password; it was not read",
                        "clipboard_copy_interrupted" => "The user took over before the app handed over the copy; copy again",
                        _ if users => "The user's clipboard was not used",
                        _ => "Private clipboard operation refused; the user's clipboard was not used instead",
                    },
                ));
            }
            Err(_) => {
                if pending.load(Ordering::SeqCst) {
                    return Err(clipboard_write_unknown());
                }
                return Err(refusal(
                    "clipboard_read_unavailable",
                    "Private clipboard operation timed out; no cached fallback",
                ));
            }
        };
        let Some(types) = native["types"].as_array().and_then(|values| {
            values
                .iter()
                .map(|v| v.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
        }) else {
            return Err(refusal(
                "clipboard_route_unavailable",
                "Native clipboard response has invalid format metadata",
            ));
        };
        let types = cua_driver_core::clipboard::normalize_types(types);
        let output = if name == "clipboard_read" {
            if !native["text"].is_null() && !native["text"].is_string() {
                return Err(refusal(
                    "clipboard_route_unavailable",
                    "Native clipboard response has invalid text metadata",
                ));
            }
            let text = native["text"].as_str().map(str::to_owned);
            serde_json::to_value(cua_driver_contract::ClipboardReadOutput {
                supported: true,
                types,
                text,
                privacy_sensitive: true,
                content_redacted_from_telemetry: true,
            })
            .unwrap()
        } else {
            serde_json::to_value(cua_driver_contract::ClipboardWriteOutput {
                supported: true,
                written_type: if file_write {
                    "file_url".into()
                } else if image_write {
                    "image".into()
                } else {
                    "text".into()
                },
                types,
                privacy_sensitive: true,
                content_redacted_from_telemetry: true,
            })
            .unwrap()
        };
        let summary = match (users, writing) {
            (true, true) => "The user's clipboard was changed; they were shown a notice.",
            (true, false) => "The user's clipboard was read; they were shown a notice.",
            _ => "Private clipboard exchange succeeded; the user's clipboard was not touched.",
        };
        Ok(Answer::new(summary, output))
    }
}

fn clipboard_write_unknown() -> Refusal {
    Refusal::reported("Native clipboard publication may have occurred; the owner connection is retired. Do not replay or use a primary fallback.",
        json!({"code":"clipboard_write_unknown","effect":"unknown","replay_safe":false,"retryable":false,"privacy_sensitive":true,"content_redacted_from_telemetry":true}))
}

fn owned_cursor_live(binding: &Value, snapshot: &Value) -> bool {
    binding["epoch"] == snapshot["epoch"]
        && lease_endpoint(binding)
            == snapshot["agent_endpoint"]
                .as_str()
                .unwrap_or("/org/cua/KWinMvp")
        && binding["id"] == snapshot["control"]["target"]
        && binding["control_revision"] == snapshot["control"]["revision"]
        && snapshot["control"]["active"] == true
        && snapshot["windows"].as_array().is_some_and(|ws| {
            ws.iter().any(|w| {
                w["id"] == binding["id"]
                    && w["pid"] == binding["pid"]
                    && w["token"] == binding["token"]
            })
        })
}

#[async_trait::async_trait]
impl WindowControlBackend for Controls {
    async fn invoke(&self, session: &str, args: &Value) -> Result<Answer, Refusal> {
        let operation = args["operation"].as_str().unwrap_or("");
        let entry = if operation == "acquire" {
            let mut entries = self.sessions.lock().unwrap();
            if entries.len() >= 128 && !entries.contains_key(session) {
                return Err(refusal(
                    "window_control_session_limit",
                    "Too many live control lifecycles",
                ));
            }
            entries.entry(session.to_owned()).or_default().clone()
        } else if let Some(entry) = self.existing(session) {
            entry
        } else {
            return Err(refusal(
                "window_control_not_acquired",
                "This lifecycle has not acquired window control",
            ));
        };
        let mut lease = entry.lock().await;
        let outcome: anyhow::Result<Value> = async {
            // Keep a temporary connection local until acquire succeeds. If the
            // tool is cancelled, dropping it revokes any unacknowledged grant.
            let conn = if operation == "acquire" {
                super::runtime::connection().await?
            } else if let Some(conn) = &lease.connection { conn.clone() }
                else { super::runtime::connection().await? };
            let mut p = if operation=="acquire" && lease.connection.is_none() {
                let pid=u32::try_from(args["pid"].as_u64().ok_or_else(|| anyhow::anyhow!("native target PID missing"))?)?;
                let window=args["window_id"].as_u64().ok_or_else(|| anyhow::anyhow!("native target window missing"))?;
                super::contexts::for_target(&conn,pid,window,true).await?
            } else {proxy_at(&conn,lease_endpoint(&lease.binding)).await?};
            let snapshot = state(&p).await?;
            anyhow::ensure!(snapshot["control_action_delegation"] == 1, "window_control_unsupported: compositor lacks action delegation");
            let w = snapshot["windows"].as_array().and_then(|ws| ws.iter().find(|w| w["pid"] == args["pid"] && w["token"] == args["window_id"]))
                .ok_or_else(|| anyhow::anyhow!("window_control_target_missing"))?;
            if operation == "acquire" {
                if lease.connection.is_some() && lease.binding["epoch"] == snapshot["epoch"]
                    && lease.binding["control_revision"] == snapshot["control"]["revision"]
                    && snapshot["control"]["active"] == true {
                    anyhow::ensure!(lease.binding["pid"]==args["pid"] && lease.binding["token"]==args["window_id"],"window_control_target_mismatch");
                    return Ok(json!({"code":"already_owned","control":snapshot["control"],"owned_by_session":true}));
                }
                let mut request = json!({"agent_endpoint":p.path().as_str(),"epoch":snapshot["epoch"], "id":w["id"], "pid":w["pid"], "token":w["token"],
                    "ttl_ms":args["ttl_ms"].as_u64().unwrap_or(10000), "filter_input":true, "focus_guard":true,
                    "task_handoff":args["task_handoff"].as_bool().unwrap_or(false),
                    "allow_focus_transfer":args["allow_focus_transfer"].as_bool().unwrap_or(false)});
                // Older effects know only guarded, exclusive reservations.
                if snapshot["native_shared_control"] == 1 {
                    use cua_driver_core::control_settings;
                    let sharing = control_settings::sharing(args.get("sharing")).map_err(anyhow::Error::msg)?;
                    request["sharing"] = json!(sharing.as_str());
                    request["card"] = json!(control_settings::card_enabled());
                    request["clipboard_key"] =
                        json!(lease.clipboard_key.get_or_insert_with(uuid::Uuid::new_v4));
                }
                if (args["allow_focus_transfer"] == true || args["wait_ms"].as_u64().unwrap_or(0)>0) && snapshot["handoff_acquire"] != 1 {
                    return Ok(json!({"code":"handoff_acquire_unsupported","control":snapshot["control"],"owned_by_session":false}));
                }
                if args["task_handoff"] == true && snapshot["task_handoff"] != 1 {
                    return Ok(json!({"code":"task_handoff_unsupported","control":snapshot["control"],"owned_by_session":false}));
                }
                if lease.binding["task_handoff"] == true {
                    request["resume_token"] = lease.binding["control_token"].clone();
                }
                let started = std::time::Instant::now();
                let mut may_reselect = lease.connection.is_none() && !request["resume_token"].is_string();
                let answer: Value = loop {
                    let raw: String = tokio::time::timeout(std::time::Duration::from_secs(2),
                        p.call("AcquireControl", &(request.to_string(),))).await??;
                    let answer: Value = serde_json::from_str(&raw)?;
                    if may_reselect && contended(&answer, w) {
                        may_reselect = false;
                        let pid = u32::try_from(args["pid"].as_u64().unwrap())?;
                        let window = args["window_id"].as_u64().unwrap();
                        let alternate = super::contexts::for_target(&conn, pid, window, true).await?;
                        if alternate.path() == p.path() { break answer; }
                        let next = state(&alternate).await?;
                        if next["control"]["active"] != false || next["control"]["task"]["state"] != "none" {
                            break answer;
                        }
                        anyhow::ensure!(next["epoch"] == snapshot["epoch"]
                            && next["agent_endpoint"] == alternate.path().as_str()
                            && next["control_action_delegation"] == 1
                            && ["handoff_acquire","task_handoff","native_shared_control"].iter().all(|key| next[*key] == snapshot[*key])
                            && next["windows"].as_array().is_some_and(|windows| windows.iter().any(|row|
                                row["pid"] == w["pid"] && row["token"] == w["token"] && row["id"] == w["id"])),
                            "window_control_target_changed");
                        request["agent_endpoint"] = json!(alternate.path().as_str());
                        p = alternate;
                        continue;
                    }
                    let retryable = answer["code"] == "physical_input_held" && answer["handoff"]["retryable"] == true;
                    let elapsed = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
                    if let Some(delay) = cua_driver_core::window_control::handoff_retry_delay(
                        args["wait_ms"].as_u64().unwrap_or(0), elapsed, retryable) {
                        tokio::time::sleep(delay).await;
                    } else { break answer; }
                };
                if answer["code"] != "granted" { return Ok(json!({"code":answer["code"],"control":answer["control"],"handoff":answer["handoff"],
                    "waited_ms":started.elapsed().as_millis(),"owned_by_session":false})); }
                request["control_token"] = answer["control_token"].clone();
                request["control_revision"] = answer["control"]["revision"].clone();
                request["task_id"] = answer["control"]["task"]["id"].clone();
                drop(p);
                lease.connection = Some(conn);
                lease.binding = request;
                return Ok(json!({"code":"granted","control":answer["control"],"owned_by_session":true}));
            }
            anyhow::ensure!(lease.binding["pid"] == args["pid"] && lease.binding["token"] == args["window_id"], "window_control_target_mismatch");
            let owned = lease.connection.is_some() && lease.binding["epoch"] == snapshot["epoch"]
                && lease.binding["control_revision"] == snapshot["control"]["revision"] && snapshot["control"]["active"] == true;
            let paused_task = lease.binding["task_handoff"] == true && snapshot["control"]["task"]["id"] == lease.binding["task_id"] && !lease.binding["task_id"].is_null();
            let answer = if operation == "release" && owned {
                let raw: String = p.call("ReleaseControl", &(lease.binding["control_token"].as_str().unwrap_or(""),)).await?;
                let answer: Value = serde_json::from_str(&raw)?;
                json!({"code":answer["code"],"control":answer["control"],"owned_by_session":false})
            } else if operation == "release" && paused_task {
                let raw: String = p.call("CancelTask", &(lease.binding["control_token"].as_str().unwrap_or(""),)).await?;
                let answer: Value = serde_json::from_str(&raw)?;
                json!({"code":answer["code"],"control":answer["control"],"owned_by_session":false})
            } else { json!({"code":"status","control":snapshot["control"],"owned_by_session":owned,"agent_blocked_by_user":w["agent_blocked_by_user"]}) };
            if operation == "release" || (!owned && !paused_task) {
                drop(p);
                lease.connection = None;
                lease.binding["control_token"] = Value::Null;
            }
            Ok(answer)
        }.await;
        match outcome {
            Ok(value)
                if matches!(
                    value["code"].as_str(),
                    Some("granted" | "released" | "status")
                ) =>
            {
                Ok(Answer::new(format!("Window control: {value}"), value))
            }
            Ok(value) => Err(Refusal::reported(
                format!("Window control refused: {}", value["code"]),
                value,
            )),
            Err(error) => Err(refusal(
                "window_control_unavailable",
                &format!("Window control unavailable: {error}"),
            )),
        }
    }
}

#[cfg(test)]
mod cursor_owner_tests {
    use super::*;
    #[test]
    fn only_explicit_contention_for_an_unrelated_window_can_reselect() {
        let w = json!({"id":"popup","control_root":"owner"});
        let mut reply = json!({"code":"already_owned","control":{"active":true,"target":"other"}});
        assert!(contended(&reply, &w));
        for code in [
            "busy",
            "client_already_owned",
            "paused",
            "physical_input_held",
            "granted",
        ] {
            reply["code"] = json!(code);
            assert!(!contended(&reply, &w));
        }
        reply["code"] = json!("already_owned");
        for id in ["owner", "popup", ""] {
            reply["control"]["target"] = json!(id);
            assert!(!contended(&reply, &w));
        }
        assert!(!contended(&Value::Null, &w));
    }

    #[test]
    fn uncertain_configuration_drop_retires_cached_owner_but_acknowledged_drop_preserves_it() {
        for acknowledged in [false, true] {
            let mut lease = Lease {
                binding: json!({"control_token":"secret"}),
                ..Default::default()
            };
            let pending = Arc::new(AtomicBool::new(true));
            let guard = PendingNativeMutation {
                lease: &mut lease,
                pending: pending.clone(),
            };
            if acknowledged {
                pending.store(false, Ordering::SeqCst);
            }
            drop(guard);
            if acknowledged {
                assert_eq!(lease.binding["control_token"], "secret");
            } else {
                assert!(lease.binding["control_token"].is_null());
            }
        }
    }
    #[test]
    fn foreign_target_is_not_evidence_to_retire_the_owner_grant() {
        let binding = json!({"id":"root","pid":9,"token":2});
        let snapshot = json!({"windows":[
            {"token":3,"pid":9,"transient":true,"control_root":"root"},
            {"token":4,"pid":9,"control_root":""},
            {"token":5,"pid":10,"control_root":"other"}]});
        assert!(owner_target_matches(
            &binding,
            &json!({"pid":9,"window_id":2}),
            &snapshot
        ));
        assert!(owner_target_matches(
            &binding,
            &json!({"pid":9,"window_id":3}),
            &snapshot
        ));
        assert!(!owner_target_matches(
            &binding,
            &json!({"pid":9,"window_id":4}),
            &snapshot
        ));
        assert!(!owner_target_matches(
            &binding,
            &json!({"pid":10,"window_id":5}),
            &snapshot
        ));
    }
    #[test]
    fn native_readback_requires_the_live_lease_identity_and_revision() {
        let binding = json!({"epoch":"a","control_revision":4,"id":"win","pid":9,"token":2});
        let live = json!({"epoch":"a","control":{"revision":4,"active":true,"target":"win"},"windows":[{"id":"win","pid":9,"token":2}]});
        assert!(owned_cursor_live(&binding, &live));
        for changed in [
            json!({"epoch":"a","agent_endpoint":"/org/cua/KWinMvp/agent1","control":live["control"],"windows":live["windows"]}),
            json!({"epoch":"a","control":{"revision":4,"active":true,"target":"other"},"windows":live["windows"]}),
            json!({"epoch":"b","control":live["control"],"windows":live["windows"]}),
            json!({"epoch":"a","control":{"revision":5,"active":true},"windows":live["windows"]}),
            json!({"epoch":"a","control":{"revision":4,"active":false},"windows":live["windows"]}),
            json!({"epoch":"a","control":live["control"],"windows":[]}),
        ] {
            assert!(!owned_cursor_live(&binding, &changed));
        }
    }
}
