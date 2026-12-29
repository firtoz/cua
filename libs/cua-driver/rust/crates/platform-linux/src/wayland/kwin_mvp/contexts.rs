// SPDX-License-Identifier: MIT

//! Read-only context addressing. Discovery never grants input authority.
use super::*;

fn endpoint(rows: &Value, pid: u32, window: u64, acquire: bool) -> anyhow::Result<String> {
    // KWin deliberately returns {} when this session cannot be admitted.
    anyhow::ensure!(
        !rows.as_object().is_some_and(|obj| obj.is_empty()),
        "KWin withheld agent contexts. Check that the Agent Seats login is active and unlocked"
    );
    let rows = rows
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("native context discovery invalid"))?;
    anyhow::ensure!(
        !rows.is_empty() && rows.len() <= 2,
        "native context count invalid"
    );
    let mut seen = std::collections::HashSet::new();
    let mut owned = Vec::new();
    let mut free = Vec::new();
    let epoch = &rows[0]["state"]["epoch"];
    anyhow::ensure!(
        epoch.as_str().is_some_and(|value| !value.is_empty()),
        "native context epoch missing"
    );
    for row in rows {
        let path = row["endpoint"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("native context endpoint missing"))?;
        anyhow::ensure!(
            matches!(path, "/org/cua/KWinMvp" | "/org/cua/KWinMvp/agent1") && seen.insert(path),
            "native context endpoint invalid/duplicate"
        );
        let snapshot = &row["state"];
        anyhow::ensure!(
            snapshot["protocol"] == 1
                && snapshot["epoch"] == *epoch
                && snapshot["agent_endpoint"] == path,
            "native context identity invalid"
        );
        let windows = snapshot["windows"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("native context windows missing"))?;
        let matches: Vec<_> = windows
            .iter()
            .filter(|w| w["token"] == window && w["pid"] == pid)
            .collect();
        anyhow::ensure!(
            matches.len() == 1,
            "native context target missing/ambiguous"
        );
        let target = matches[0];
        if snapshot["control"]["active"] == true {
            let root = &snapshot["control"]["target"];
            anyhow::ensure!(
                root.as_str().is_some_and(|value| !value.is_empty()),
                "native context control target missing"
            );
            if target["id"] == *root || target["control_root"] == *root {
                owned.push(path);
            }
        } else {
            anyhow::ensure!(
                snapshot["control"]["active"] == false,
                "native context activity invalid"
            );
            // A paused task retains its exact observation/acquisition address.
            // Returning the default context would bypass takeover perception gates.
            if in_window_family(
                &snapshot["windows"],
                target["id"].as_str().unwrap_or(""),
                snapshot["control"]["task"]["window_id"]
                    .as_str()
                    .unwrap_or(""),
            ) {
                owned.push(path);
            } else if snapshot["control"]["task"]["state"] == "none" {
                free.push(path);
            }
        }
    }
    anyhow::ensure!(
        seen.contains("/org/cua/KWinMvp"),
        "native primary context missing"
    );
    anyhow::ensure!(
        owned.len() <= 1,
        "native target has conflicting context bindings"
    );
    if let Some(path) = owned.first() {
        return Ok((*path).to_owned());
    }
    if acquire {
        return free
            .first()
            .map(|path| (*path).to_owned())
            .ok_or_else(|| anyhow::anyhow!("native agent contexts occupied"));
    }
    // This is an unowned observation address, never a fallback grant.
    anyhow::ensure!(
        seen.contains("/org/cua/KWinMvp"),
        "native primary context missing"
    );
    Ok("/org/cua/KWinMvp".to_owned())
}

fn in_window_family(windows: &Value, target: &str, root: &str) -> bool {
    if root.is_empty() || target.is_empty() {
        return false;
    }
    let Some(rows) = windows.as_array() else {
        return false;
    };
    let mut current = target;
    let mut seen = std::collections::HashSet::new();
    while seen.insert(current) && seen.len() <= rows.len() + 1 {
        if current == root {
            return true;
        }
        let Some(parent) = rows
            .iter()
            .find(|row| row["id"] == current)
            .and_then(|row| row["transient_for"].as_str())
        else {
            return false;
        };
        if parent.is_empty() {
            return false;
        }
        current = parent;
    }
    false
}
pub(super) fn task_blocks_window(snapshot: &Value, target: &Value) -> bool {
    let task = &snapshot["control"]["task"];
    !matches!(task["state"].as_str(), Some("none" | "running"))
        && in_window_family(
            &snapshot["windows"],
            target.as_str().unwrap_or(""),
            task["window_id"].as_str().unwrap_or(""),
        )
}

pub(super) async fn for_target(
    conn: &zbus::Connection,
    pid: u32,
    window: u64,
    acquire: bool,
) -> anyhow::Result<zbus::Proxy<'_>> {
    let root = proxy(conn).await?;
    let raw: String = match root.call("ListAgentContexts", &()).await {
        Ok(value) => value,
        Err(zbus::Error::MethodError(name, _, _))
            if name.as_str() == "org.freedesktop.DBus.Error.UnknownMethod" =>
        {
            return Ok(root)
        }
        Err(cause) => return Err(cause.into()),
    };
    anyhow::ensure!(
        raw.len() <= 1024 * 1024,
        "native context discovery too large"
    );
    let rows: Value = serde_json::from_str(&raw)?;
    proxy_at(conn, &endpoint(&rows, pid, window, acquire)?).await
}

pub(super) async fn for_args<'a>(
    conn: &'a zbus::Connection,
    args: &Value,
) -> anyhow::Result<zbus::Proxy<'a>> {
    let pid = u32::try_from(
        args["pid"]
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("native target PID missing"))?,
    )?;
    let window = args["window_id"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("native target window missing"))?;
    for_target(conn, pid, window, false).await
}

pub(super) async fn for_window(
    conn: &zbus::Connection,
    window: u64,
    pid: Option<u32>,
) -> anyhow::Result<zbus::Proxy<'_>> {
    let pid = if let Some(pid) = pid {
        pid
    } else {
        let root = proxy(conn).await?;
        let snapshot = state(&root).await?;
        let rows = snapshot["windows"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("native windows missing"))?;
        let matches: Vec<_> = rows.iter().filter(|row| row["token"] == window).collect();
        anyhow::ensure!(matches.len() == 1, "native target missing/ambiguous");
        u32::try_from(
            matches[0]["pid"]
                .as_u64()
                .ok_or_else(|| anyhow::anyhow!("native target PID missing"))?,
        )?
    };
    for_target(conn, pid, window, false).await
}

#[cfg(test)]
mod tests {
    use super::*;
    fn context(path: &str, active: bool, target: &str) -> Value {
        json!({"endpoint":path,"state":{"protocol":1,"epoch":"epoch","agent_endpoint":path,
            "control":{"active":active,"target":target,"task":{"state":"none","window_id":""}},"windows":[
                {"token":1,"pid":10,"id":"first","control_root":""},
                {"token":2,"pid":20,"id":"second","control_root":""}]}})
    }
    #[test]
    fn denied_discovery_never_selects_a_default_seat() {
        for acquire in [true, false] {
            let error = endpoint(&json!({}), 10, 1, acquire).unwrap_err();
            assert!(error.to_string().contains("withheld agent contexts"));
            assert!(endpoint(&json!({"unknown":1}), 10, 1, acquire).is_err());
        }
    }

    #[test]
    fn exact_target_and_explicit_acquisition_select_separate_contexts() {
        let a = "/org/cua/KWinMvp";
        let b = "/org/cua/KWinMvp/agent1";
        let rows = json!([context(a, true, "first"), context(b, false, "")]);
        assert_eq!(endpoint(&rows, 10, 1, false).unwrap(), a);
        assert_eq!(endpoint(&rows, 20, 2, true).unwrap(), b);
        assert_eq!(endpoint(&rows, 20, 2, false).unwrap(), a);
        let rows = json!([context(a, true, "first"), context(b, true, "second")]);
        assert_eq!(endpoint(&rows, 20, 2, false).unwrap(), b);
        assert!(endpoint(&rows, 99, 2, true).is_err());
        let mut paused = context(b, false, "");
        paused["state"]["control"]["task"] = json!({"window_id":"second","state":"paused"});
        let rows = json!([context(a, true, "first"), paused]);
        assert_eq!(endpoint(&rows, 20, 2, false).unwrap(), b);
        assert_eq!(endpoint(&rows, 20, 2, true).unwrap(), b);
        let mut paused = context(a, false, "");
        paused["state"]["control"]["task"] = json!({"window_id":"first","state":"paused"});
        let rows = json!([paused, context(b, false, "")]);
        assert_eq!(endpoint(&rows, 20, 2, true).unwrap(), b);
    }
    #[test]
    fn paused_family_keeps_its_context_and_blocks_descendant_perception() {
        let a = "/org/cua/KWinMvp";
        let b = "/org/cua/KWinMvp/agent1";
        let mut first = context(a, true, "first");
        let mut second = context(b, false, "");
        let child = json!({"token":3,"pid":20,"id":"child","transient_for":"second"});
        first["state"]["windows"]
            .as_array_mut()
            .unwrap()
            .push(child.clone());
        second["state"]["windows"]
            .as_array_mut()
            .unwrap()
            .push(child);
        second["state"]["control"]["task"] = json!({"state":"paused","window_id":"second"});
        assert_eq!(
            endpoint(&json!([first, second.clone()]), 20, 3, false).unwrap(),
            b
        );
        assert!(task_blocks_window(&second["state"], &json!("child")));
        assert!(!task_blocks_window(&second["state"], &json!("first")));
        second["state"]["control"]["task"]["state"] = json!("running");
        assert!(!task_blocks_window(&second["state"], &json!("child")));
    }
    #[test]
    fn conflicting_or_untrusted_context_descriptions_refuse() {
        let a = "/org/cua/KWinMvp";
        let b = "/org/cua/KWinMvp/agent1";
        assert!(endpoint(
            &json!([context(a, true, "first"), context(b, true, "first")]),
            10,
            1,
            false
        )
        .is_err());
        assert!(endpoint(&json!([context("/arbitrary", false, "")]), 10, 1, true).is_err());
        assert!(endpoint(
            &json!([context(a, false, ""), context(a, false, "")]),
            10,
            1,
            true
        )
        .is_err());
        let mut changed = context(b, false, "");
        changed["state"]["epoch"] = json!("replacement");
        assert!(endpoint(&json!([context(a, true, "first"), changed]), 20, 2, true).is_err());
        assert!(endpoint(&json!([]), 10, 1, true).is_err());
    }
}

#[cfg(test)]
mod capture_binding_tests {
    use super::*;
    #[test]
    fn equal_revisions_on_different_endpoints_are_not_the_same_observation() {
        let a = json!({"epoch":"epoch","revision":1,"agent_endpoint":"/org/cua/KWinMvp"});
        let mut b = a.clone();
        b["agent_endpoint"] = json!("/org/cua/KWinMvp/agent1");
        assert!(!same_control_binding(&a, &b));
        assert!(same_control_binding(&a, &a));
        b = a.clone();
        b.as_object_mut().unwrap().remove("agent_endpoint");
        assert!(same_control_binding(&a, &b));
    }
}

// Whole-output observation includes every private context. A takeover on either
// owner must stop capture; the other owner's exact window route remains separate.
#[cfg(test)]
pub(super) fn output_control_binding(snapshot: &Value) -> anyhow::Result<Value> {
    let count = match snapshot.get("agent_context_count") {
        Some(value) => value
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("kwin_output_contexts_invalid"))?,
        None => 1,
    };
    anyhow::ensure!((1..=2).contains(&count), "kwin_output_contexts_invalid");
    let legacy;
    let rows = if let Some(value) = snapshot.get("context_controls") {
        value
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("kwin_output_contexts_invalid"))?
    } else {
        anyhow::ensure!(count == 1, "kwin_output_contexts_unavailable");
        legacy = vec![json!({"endpoint":"/org/cua/KWinMvp","control":snapshot["control"]})];
        &legacy
    };
    anyhow::ensure!(rows.len() == count as usize, "kwin_output_contexts_invalid");
    let mut seen = std::collections::HashSet::new();
    let mut binding = Vec::new();
    for row in rows {
        let endpoint = row["endpoint"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("kwin_output_contexts_invalid"))?;
        anyhow::ensure!(
            matches!(endpoint, "/org/cua/KWinMvp" | "/org/cua/KWinMvp/agent1")
                && seen.insert(endpoint),
            "kwin_output_contexts_invalid"
        );
        let control = &row["control"];
        anyhow::ensure!(
            control["revision"].as_u64().is_some(),
            "kwin_output_contexts_invalid"
        );
        anyhow::ensure!(
            matches!(control["task"]["state"].as_str(), Some("none" | "running")),
            "kwin_task_paused"
        );
        binding.push(json!({"endpoint":endpoint,"revision":control["revision"],"task_state":control["task"]["state"]}));
    }
    anyhow::ensure!(
        seen.contains("/org/cua/KWinMvp"),
        "kwin_output_contexts_invalid"
    );
    binding.sort_by(|a, b| a["endpoint"].as_str().cmp(&b["endpoint"].as_str()));
    Ok(json!(binding))
}
#[cfg(test)]
mod output_tests {
    use super::*;
    #[test]
    fn either_paused_context_refuses_whole_output_and_revision_changes_bind() {
        let control = json!({"revision":1,"task":{"state":"running"}});
        let snapshot = json!({"agent_context_count":2,"context_controls":[
            {"endpoint":"/org/cua/KWinMvp","control":control},
            {"endpoint":"/org/cua/KWinMvp/agent1","control":control}]});
        let before = output_control_binding(&snapshot).unwrap();
        for index in 0..2 {
            let mut changed = snapshot.clone();
            changed["context_controls"][index]["control"]["task"]["state"] = json!("paused");
            assert_eq!(
                output_control_binding(&changed).unwrap_err().to_string(),
                "kwin_task_paused"
            );
            changed = snapshot.clone();
            changed["context_controls"][index]["control"]["revision"] = json!(2);
            assert_ne!(output_control_binding(&changed).unwrap(), before);
        }
        assert!(
            output_control_binding(&json!({"agent_context_count":2,"control":control})).is_err()
        );
        assert!(output_control_binding(&json!({"control":control})).is_ok());
        assert!(
            output_control_binding(&json!({"control":control,"context_controls":null})).is_err()
        );
        assert!(
            output_control_binding(&json!({"control":control,"agent_context_count":"two"}))
                .is_err()
        );
        let mut changed = snapshot.clone();
        changed["context_controls"][1]["endpoint"] = json!("/org/cua/KWinMvp");
        assert!(output_control_binding(&changed).is_err());
    }
}

#[cfg(test)]
mod element_observation_owner_tests {
    use super::super::{element_observation_owned, NativeTargetBinding};
    use serde_json::json;
    #[test]
    fn another_observers_handle_cannot_be_used_with_a_valid_same_target_grant() {
        let mut binding = NativeTargetBinding {
            identity: json!({"pid":10,"token":2}),
            control: json!({"revision":1}),
            session_owner: Some("authenticated-a".into()),
        };
        assert!(element_observation_owned(&binding, Some("authenticated-a")));
        assert!(!element_observation_owned(
            &binding,
            Some("authenticated-b")
        ));
        assert!(!element_observation_owned(&binding, None));
        binding.session_owner = None;
        assert!(!element_observation_owned(
            &binding,
            Some("authenticated-a")
        ));
        binding.session_owner = Some(String::new());
        assert!(!element_observation_owned(&binding, Some("")));
    }
}
