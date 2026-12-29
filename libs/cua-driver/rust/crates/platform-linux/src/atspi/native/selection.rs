// SPDX-License-Identifier: MIT

//! Experimental GTK4 selection handles. Producer metadata is read-only;
//! mutations continue through the reserved native seat after fresh identity proof.
use super::*;

#[derive(Debug, Clone, PartialEq)]
pub struct SelectionWitness {
    model: ObjectRef,
    kind: String,
    fingerprint: String,
    surface_id: u32,
    window_id: String,
    client_id: String,
}

#[cfg(feature = "kwin-mvp")]
pub(super) use backend::*;
#[cfg(feature = "kwin-mvp")]
mod backend {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::collections::{BTreeMap, HashSet};
    #[derive(Debug, Clone, PartialEq)]
    struct Surface {
        id: u32,
        size: (i32, i32),
        rect: (i32, i32, i32, i32),
    }

    type Attributes = std::collections::HashMap<String, String>;
    fn surface(attrs: &Attributes) -> Result<Surface> {
        anyhow::ensure!(
            attrs
                .get("gtk:component-surface-contract")
                .map(String::as_str)
                == Some("wayland-widget-v1"),
            "selection surface contract absent"
        );
        fn numbers(value: Option<&String>, count: usize) -> Result<Vec<i32>> {
            let values: Vec<i32> = value
                .ok_or_else(|| anyhow!("surface metadata absent"))?
                .split(',')
                .map(str::parse)
                .collect::<std::result::Result<_, _>>()?;
            anyhow::ensure!(values.len() == count, "invalid surface metadata");
            Ok(values)
        }
        let id = attrs
            .get("gtk:wayland-surface-id")
            .ok_or_else(|| anyhow!("surface identity absent"))?
            .parse::<u32>()?;
        let size = numbers(attrs.get("gtk:wayland-surface-size"), 2)?;
        let rect = numbers(attrs.get("gtk:component-surface-extents"), 4)?;
        anyhow::ensure!(
            id > 0 && size[0] > 0 && size[1] > 0 && rect[2] > 0 && rect[3] > 0,
            "invalid surface dimensions"
        );
        Ok(Surface {
            id,
            size: (size[0], size[1]),
            rect: (rect[0], rect[1], rect[2], rect[3]),
        })
    }

    fn native_surface<'a>(
        windows: &'a [serde_json::Value],
        token: u64,
        proof: &Surface,
    ) -> Result<&'a serde_json::Value> {
        // Resource IDs are per wl_client. A PID may own multiple clients: reject
        // duplicate IDs across the whole PID, rather than guessing by title/position.
        let candidates: Vec<_> = windows
            .iter()
            .filter(|w| w["native_surface_id"].as_u64() == Some(u64::from(proof.id)))
            .collect();
        anyhow::ensure!(
            candidates.len() == 1,
            "native surface identity unavailable or ambiguous"
        );
        let w = candidates[0];
        anyhow::ensure!(
            w["token"] == token
                && w["native"] == true
                && w["shown"] == true
                && w["minimized"] == false
                && w["on_current_activity"] == true
                && w["on_current_desktop"] == true
                && w["transform"] == 0,
            "native selection target changed or hidden"
        );
        let scale = w["scale"]
            .as_f64()
            .filter(|n| n.is_finite() && *n > 0.)
            .ok_or_else(|| anyhow!("native scale absent"))?;
        let tolerance = 1. / scale + 0.001;
        for (i, expected) in [(2, proof.size.0), (3, proof.size.1)] {
            let actual = w["buffer"][i]
                .as_f64()
                .filter(|n| n.is_finite())
                .ok_or_else(|| anyhow!("native buffer absent"))?;
            anyhow::ensure!(
                (actual - f64::from(expected)).abs() <= tolerance,
                "native surface dimensions disagree"
            );
        }
        anyhow::ensure!(
            w["id"].as_str().is_some_and(|s| !s.is_empty())
                && w["native_client_token"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty()),
            "native identity absent"
        );
        if w["popup"] == true {
            let parent = windows
                .iter()
                .find(|parent| parent["id"] == w["transient_for"])
                .ok_or_else(|| anyhow!("native popup parent absent"))?;
            let root = windows
                .iter()
                .find(|root| root["id"] == w["control_root"])
                .ok_or_else(|| anyhow!("native popup root absent"))?;
            anyhow::ensure!(
                parent["native_client_token"] == w["native_client_token"]
                    && root["native_client_token"] == w["native_client_token"]
                    && root["popup"] == false,
                "native popup client/root changed"
            );
        }
        Ok(w)
    }

    async fn attrs(acc: &AccessibleProxy<'_>) -> Result<Attributes> {
        call(acc.get_attributes())
            .await
            .ok_or_else(|| anyhow!("selection metadata timeout"))?
            .map_err(Into::into)
    }
    async fn children(
        conn: &AccessibilityConnection,
        raw: &RawObjectRef,
        limit: usize,
    ) -> Result<Vec<RawObjectRef>> {
        let acc = accessible_for(conn, raw).await?;
        let count = call(acc.child_count())
            .await
            .ok_or_else(|| anyhow!("selection child count timeout"))??;
        anyhow::ensure!(
            count >= 0 && count as usize <= limit,
            "selection cohort exceeds bound"
        );
        let values = call(acc.get_children())
            .await
            .ok_or_else(|| anyhow!("selection children timeout"))??;
        anyhow::ensure!(
            values.len() == count as usize,
            "selection membership changed"
        );
        let result: Vec<_> = values
            .iter()
            .map(|v| RawObjectRef::from_atspi(v).ok_or_else(|| anyhow!("invalid selection child")))
            .collect::<Result<_>>()?;
        anyhow::ensure!(
            result.iter().all(|r| r.name == raw.name),
            "selection child owner changed"
        );
        Ok(result)
    }
    async fn parent(conn: &AccessibilityConnection, raw: &RawObjectRef) -> Result<RawObjectRef> {
        let acc = accessible_for(conn, raw).await?;
        let value = call(acc.parent())
            .await
            .ok_or_else(|| anyhow!("selection parent timeout"))??;
        let value =
            RawObjectRef::from_atspi(&value).ok_or_else(|| anyhow!("selection parent absent"))?;
        anyhow::ensure!(value.name == raw.name, "selection ancestor owner changed");
        Ok(value)
    }

    /// Add only a uniquely mapped popup subtree as an observation seed. Its exact
    /// surface ID comes from GTK and the native server, never a guessed offset.
    pub(crate) async fn scope_seeds(
        conn: &AccessibilityConnection,
        pid: u32,
        token: u64,
        seeds: &[RawObjectRef],
    ) -> Result<Vec<RawObjectRef>> {
        let windows = call(crate::wayland::kwin_mvp::owned_native_windows(pid))
            .await
            .ok_or_else(|| anyhow!("native surfaces timeout"))??;
        let native = windows
            .iter()
            .find(|w| w["token"] == token)
            .ok_or_else(|| anyhow!("native target absent"))?;
        if native["popup"] != true {
            return Ok(seeds.to_vec());
        }
        let target = native["native_surface_id"]
            .as_u64()
            .ok_or_else(|| anyhow!("native popup surface absent"))?;
        let mut stack: Vec<_> = seeds.iter().cloned().map(|r| (r, 0)).collect();
        let mut seen = HashSet::new();
        let mut matches = Vec::new();
        while let Some((raw, depth)) = stack.pop() {
            anyhow::ensure!(
                depth <= 32
                    && seen.len() < 512
                    && seen.insert((raw.name.clone(), raw.path.clone())),
                "popup ancestry exceeds bound or repeats"
            );
            let acc = accessible_for(conn, &raw).await?;
            if let Ok(proof) = surface(&attrs(&acc).await?) {
                if u64::from(proof.id) == target {
                    native_surface(&windows, token, &proof)?;
                    matches.push(raw);
                    // The first matching ancestor owns the native surface subtree.
                    continue;
                }
            }
            stack.extend(
                children(conn, &raw, 128)
                    .await?
                    .into_iter()
                    .map(|r| (r, depth + 1)),
            );
        }
        anyhow::ensure!(
            matches.len() == 1,
            "native popup accessibility root unavailable or ambiguous"
        );
        let mut result = seeds.to_vec();
        result.push(matches.remove(0));
        Ok(result)
    }

    pub(crate) async fn frame_matches(
        conn: &AccessibilityConnection,
        windows: &[serde_json::Value],
        token: u64,
        seeds: &[RawObjectRef],
    ) -> Option<usize> {
        let mut candidates = Vec::new();
        for (i, raw) in seeds.iter().enumerate() {
            let acc = call(accessible_for(conn, raw)).await?.ok()?;
            if let Ok(proof) = surface(&attrs(&acc).await.ok()?) {
                if native_surface(windows, token, &proof).is_ok() {
                    candidates.push(i);
                }
            }
        }
        (candidates.len() == 1).then(|| candidates[0])
    }

    /// Global logical rectangle, projected from the actual native surface buffer.
    pub(crate) fn project(
        attrs: &Attributes,
        windows: &[serde_json::Value],
        token: u64,
    ) -> Result<(f64, f64, u32, u32)> {
        let proof = surface(attrs)?;
        let w = native_surface(windows, token, &proof)?;
        let (x, y, width, height) = proof.rect;
        let bx = w["buffer"][0]
            .as_f64()
            .filter(|v| v.is_finite())
            .ok_or_else(|| anyhow!("native buffer origin absent"))?;
        let by = w["buffer"][1]
            .as_f64()
            .filter(|v| v.is_finite())
            .ok_or_else(|| anyhow!("native buffer origin absent"))?;
        let cx = w["client"][0]
            .as_f64()
            .ok_or_else(|| anyhow!("native client absent"))?;
        let cy = w["client"][1]
            .as_f64()
            .ok_or_else(|| anyhow!("native client absent"))?;
        let cw = w["client"][2]
            .as_f64()
            .ok_or_else(|| anyhow!("native client absent"))?;
        let ch = w["client"][3]
            .as_f64()
            .ok_or_else(|| anyhow!("native client absent"))?;
        let global = (bx + f64::from(x), by + f64::from(y));
        // Rounded edges may extend by a pixel into shadow. The full actual control
        // and its centre must stay in the client before native delivery is allowed.
        anyhow::ensure!(
            global.0 >= cx - 1.
                && global.1 >= cy - 1.
                && global.0 + f64::from(width) <= cx + cw + 1.
                && global.1 + f64::from(height) <= cy + ch + 1.,
            "selection outside native client"
        );
        Ok((global.0, global.1, width as u32, height as u32))
    }

    pub(crate) fn control_project(
        metadata: &Attributes,
        windows: &[serde_json::Value],
        token: u64,
    ) -> Result<(f64, f64, u32, u32)> {
        let (x, y, w, h) = project(metadata, windows, token)?;
        let native = native_surface(windows, token, &surface(metadata)?)?;
        Ok((
            x - native["client"][0]
                .as_f64()
                .ok_or_else(|| anyhow!("native client absent"))?,
            y - native["client"][1]
                .as_f64()
                .ok_or_else(|| anyhow!("native client absent"))?,
            w,
            h,
        ))
    }

    async fn owner(conn: &AccessibilityConnection, raw: &RawObjectRef, pid: u32) -> Result<()> {
        let dbus = atspi::zbus::fdo::DBusProxy::new(conn.connection()).await?;
        anyhow::ensure!(
            raw.name.starts_with(':')
                && call(dbus.get_connection_unix_process_id(
                    atspi::zbus::names::BusName::try_from(raw.name.as_str())?
                ))
                .await
                .ok_or_else(|| anyhow!("selection owner timeout"))??
                    == pid,
            "selection owner changed"
        );
        Ok(())
    }

    async fn model_signature(
        conn: &AccessibilityConnection,
        raw: &RawObjectRef,
        prefix: &str,
        contract: &str,
    ) -> Result<String> {
        let acc = accessible_for(conn, raw).await?;
        let attributes = attrs(&acc).await?;
        let value = attributes
            .get(&format!("gtk:{prefix}-model-signature"))
            .ok_or_else(|| anyhow!("complete selection model unavailable"))?;
        anyhow::ensure!(
            attributes
                .get(&format!("gtk:{prefix}-model-contract"))
                .map(String::as_str)
                == Some(contract)
                && value.len() == 64
                && value
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "selection model unqualified"
        );
        Ok(value.clone())
    }
    async fn signature(conn: &AccessibilityConnection, raw: &RawObjectRef) -> Result<String> {
        model_signature(conn, raw, "dropdown", "string-list-v1").await
    }

    fn stable_states(states: &StateSet) -> Vec<bool> {
        [
            State::Enabled,
            State::Sensitive,
            State::Showing,
            State::Visible,
            State::Selectable,
            State::ReadOnly,
            State::Defunct,
        ]
        .into_iter()
        .map(|s| states.contains(s))
        .collect()
    }

    /// Hash the entire observed direct cohort, including disabled members and their
    /// native labels. No ordinal alone identifies an item and Selected is excluded.
    async fn cohort(
        conn: &AccessibilityConnection,
        raw: &RawObjectRef,
        kind: &str,
    ) -> Result<String> {
        let members = children(conn, raw, 128).await?;
        anyhow::ensure!(!members.is_empty(), "empty selection cohort");
        let mut digest = Sha256::new();
        let mut bytes = 0usize;
        for member in &members {
            let acc = accessible_for(conn, member).await?;
            let role = call(acc.get_role_name())
                .await
                .ok_or_else(|| anyhow!("selection role timeout"))??;
            let metadata = attrs(&acc).await?;
            anyhow::ensure!(
                (role == "list item" && kind != "column-row"
                    || role == "row" && kind == "column-row")
                    && metadata.get("gtk:list-item-states").map(String::as_str)
                        == Some("widget-selectable-v1")
                    && metadata.get("gtk:list-item-kind").map(String::as_str)
                        == Some(if kind == "column-row" {
                            "factory-row"
                        } else {
                            kind
                        })
                    && (kind != "column-row" || column_identity(&metadata).is_ok()),
                "selection cohort kind unqualified"
            );
            let mut stack = vec![(member.clone(), 0)];
            let mut seen = HashSet::new();
            while let Some((node, depth)) = stack.pop() {
                anyhow::ensure!(
                    depth <= 8
                        && seen.len() < 32
                        && seen.insert((node.name.clone(), node.path.clone())),
                    "selection item subtree unbounded"
                );
                let acc = accessible_for(conn, &node).await?;
                let metadata = attrs(&acc).await?;
                let states = call(acc.get_state())
                    .await
                    .ok_or_else(|| anyhow!("selection state timeout"))??;
                let name = call(acc.name())
                    .await
                    .ok_or_else(|| anyhow!("selection label timeout"))??;
                let description = call(acc.description())
                    .await
                    .ok_or_else(|| anyhow!("selection description timeout"))??;
                let role = call(acc.get_role_name())
                    .await
                    .ok_or_else(|| anyhow!("selection role timeout"))??;
                bytes += name.len() + description.len();
                anyhow::ensure!(bytes <= 65536, "selection labels exceed bound");
                let contract: BTreeMap<_, _> = metadata
                    .iter()
                    .filter(|(k, _)| {
                        k.starts_with("gtk:list-item-") || k.starts_with("gtk:column-row-")
                    })
                    .collect();
                let record = serde_json::to_vec(&(
                    node.name.as_str(),
                    node.path.as_str(),
                    role,
                    name,
                    description,
                    stable_states(&states),
                    contract,
                ))?;
                digest.update((record.len() as u64).to_le_bytes());
                digest.update(record);
                let descendants = children(conn, &node, 32).await?;
                stack.extend(descendants.into_iter().rev().map(|r| (r, depth + 1)));
            }
        }
        anyhow::ensure!(
            children(conn, raw, 128)
                .await?
                .iter()
                .map(|r| (&r.name, &r.path))
                .eq(members.iter().map(|r| (&r.name, &r.path))),
            "selection cohort changed while reading"
        );
        Ok(format!("{:x}", digest.finalize()))
    }

    fn column_identity(metadata: &Attributes) -> Result<String> {
        anyhow::ensure!(
            metadata.get("gtk:column-row-contract").map(String::as_str)
                == Some("rendered-string-rows-v1"),
            "column row contract absent"
        );
        let signature = metadata
            .get("gtk:column-row-model-signature")
            .ok_or_else(|| anyhow!("column row model absent"))?;
        anyhow::ensure!(
            signature.len() == 64
                && signature
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "column row signature invalid"
        );
        let identity = metadata
            .get("gtk:column-row-identity")
            .ok_or_else(|| anyhow!("column row item absent"))?;
        let values = identity
            .trim_end_matches(':')
            .split(':')
            .map(str::parse::<u64>)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        anyhow::ensure!(
            values.len() == 5
                && values[0] < 128
                && values[1] > 0
                && values[2] > 0
                && values[4] <= 65536,
            "column row identity invalid"
        );
        Ok(format!("{}:{}", signature, identity))
    }

    async fn item_label(
        conn: &AccessibilityConnection,
        raw: &RawObjectRef,
        require_enabled: bool,
    ) -> Result<String> {
        let is_row = call(accessible_for(conn, raw).await?.get_role_name())
            .await
            .ok_or_else(|| anyhow!("row role timeout"))??
            == "row";
        let mut stack = vec![(raw.clone(), 0)];
        let mut labels = Vec::new();
        let mut seen = HashSet::new();
        while let Some((node, depth)) = stack.pop() {
            anyhow::ensure!(
                depth <= 8
                    && seen.len() < 32
                    && seen.insert((node.name.clone(), node.path.clone())),
                "selection label subtree unbounded"
            );
            let acc = accessible_for(conn, &node).await?;
            let states = call(acc.get_state())
                .await
                .ok_or_else(|| anyhow!("selection state timeout"))??;
            if require_enabled {
                anyhow::ensure!(
                    is_showing_state(&states)
                        && is_enabled_state(&states)
                        && states.contains(State::Sensitive)
                        && !states.contains(State::Defunct)
                        && !states.contains(State::ReadOnly),
                    "selection item or descendant disabled"
                );
            }
            let role = call(acc.get_role_name())
                .await
                .ok_or_else(|| anyhow!("selection label role timeout"))??;
            if is_row {
                anyhow::ensure!(
                    matches!(
                        role.as_str(),
                        "row" | "grid cell" | "table cell" | "cell" | "label" | "button"
                    ),
                    "custom row content unqualified"
                );
            }
            if role == "label" {
                labels.push(
                    call(acc.name())
                        .await
                        .ok_or_else(|| anyhow!("selection text timeout"))??,
                );
            }
            stack.extend(
                children(conn, &node, 32)
                    .await?
                    .into_iter()
                    .rev()
                    .map(|r| (r, depth + 1)),
            );
        }
        anyhow::ensure!(
            (!is_row && labels.len() == 1 || is_row && !labels.is_empty() && labels.len() <= 16)
                && labels.iter().all(|s| !s.is_empty())
                && labels.iter().map(String::len).sum::<usize>() <= 65536,
            "exact selection label unavailable"
        );
        Ok(labels.join(" "))
    }

    async fn observe(
        conn: &AccessibilityConnection,
        raw: &RawObjectRef,
        pid: u32,
        token: u64,
        live: bool,
    ) -> Result<(SelectionWitness, String)> {
        owner(conn, raw, pid).await?;
        let acc = accessible_for(conn, raw).await?;
        let role = call(acc.get_role_name())
            .await
            .ok_or_else(|| anyhow!("selection role timeout"))??;
        anyhow::ensure!(
            matches!(role.as_str(), "toggle button" | "list item" | "row"),
            "selection role unqualified"
        );
        let metadata = attrs(&acc).await?;
        let proof = surface(&metadata)?;
        let windows = call(crate::wayland::kwin_mvp::owned_native_windows(pid))
            .await
            .ok_or_else(|| anyhow!("native surfaces timeout"))??;
        let window = native_surface(&windows, token, &proof)?;
        let states = call(acc.get_state())
            .await
            .ok_or_else(|| anyhow!("selection state timeout"))??;
        if live {
            anyhow::ensure!(
                is_showing_state(&states)
                    && is_enabled_state(&states)
                    && states.contains(State::Sensitive)
                    && !states.contains(State::Defunct)
                    && !states.contains(State::ReadOnly),
                "selection hidden or disabled"
            );
        }
        let (model, kind, fingerprint, label) = if role == "toggle button" {
            let model = parent(conn, raw).await?;
            let model_acc = accessible_for(conn, &model).await?;
            anyhow::ensure!(
                call(model_acc.get_role_name())
                    .await
                    .ok_or_else(|| anyhow!("combo role timeout"))??
                    == "combo box",
                "toggle is not a qualified dropdown"
            );
            let fingerprint = signature(conn, &model).await?;
            let model_attrs = attrs(&model_acc).await?;
            anyhow::ensure!(
                surface(&model_attrs)?.id == proof.id,
                "combo parent surface changed"
            );
            if live {
                let states = call(model_acc.get_state())
                    .await
                    .ok_or_else(|| anyhow!("combo state timeout"))??;
                anyhow::ensure!(
                    is_showing_state(&states)
                        && is_enabled_state(&states)
                        && states.contains(State::Sensitive),
                    "combo disabled"
                );
            }
            let label = model_attrs
                .get("valuetext")
                .cloned()
                .ok_or_else(|| anyhow!("combo value unavailable"))?;
            (model, "dropdown".to_owned(), fingerprint, label)
        } else {
            anyhow::ensure!(
                metadata.get("gtk:list-item-states").map(String::as_str)
                    == Some("widget-selectable-v1"),
                "item state unqualified"
            );
            let kind = if role == "row" {
                column_identity(&metadata)?;
                anyhow::ensure!(
                    metadata.get("gtk:list-item-kind").map(String::as_str) == Some("factory-row"),
                    "column row producer type absent"
                );
                "column-row".to_owned()
            } else {
                metadata
                    .get("gtk:list-item-kind")
                    .ok_or_else(|| anyhow!("item kind absent"))?
                    .clone()
            };
            anyhow::ensure!(
                matches!(kind.as_str(), "box-row" | "factory-row" | "column-row"),
                "item kind unqualified"
            );
            if live {
                anyhow::ensure!(
                    metadata.get("gtk:list-item-selectable").map(String::as_str) == Some("true")
                        && metadata
                            .get("gtk:list-item-activatable")
                            .map(String::as_str)
                            == Some("true")
                        && states.contains(State::Selectable),
                    "item not selectable or activatable"
                );
            }
            let model = parent(conn, raw).await?;
            let cohort_signature = cohort(conn, &model, &kind).await?;
            let fingerprint = if kind == "column-row" {
                anyhow::ensure!(window["popup"] != true, "column row popup unqualified");
                format!("{}:{}", column_identity(&metadata)?, cohort_signature)
            } else if kind == "factory-row" {
                anyhow::ensure!(
                    window["popup"] == true,
                    "standalone virtualized factory model unqualified"
                );
                let mut ancestor = model.clone();
                let mut dropdown = None;
                for _ in 0..32 {
                    let acc = accessible_for(conn, &ancestor).await?;
                    if call(acc.get_role_name())
                        .await
                        .ok_or_else(|| anyhow!("combo ancestry timeout"))??
                        == "combo box"
                    {
                        dropdown = Some(ancestor);
                        break;
                    }
                    ancestor = parent(conn, &ancestor).await?;
                }
                let dropdown = dropdown.ok_or_else(|| anyhow!("owning dropdown unavailable"))?;
                let model_signature = signature(conn, &dropdown).await?;
                let a = attrs(&accessible_for(conn, &dropdown).await?).await?;
                let parent_native = windows
                    .iter()
                    .find(|w| w["id"] == window["transient_for"])
                    .ok_or_else(|| anyhow!("popup parent lost"))?;
                native_surface(
                    &windows,
                    parent_native["token"]
                        .as_u64()
                        .ok_or_else(|| anyhow!("popup parent token absent"))?,
                    &surface(&a)?,
                )?;
                format!(
                    "{}:{}:{}:{}",
                    dropdown.name, dropdown.path, model_signature, cohort_signature
                )
            } else {
                anyhow::ensure!(window["popup"] != true, "box-row popup unqualified");
                format!(
                    "{}:{}",
                    model_signature(conn, &model, "listbox", "label-rows-v1").await?,
                    cohort_signature
                )
            };
            (model, kind, fingerprint, item_label(conn, raw, live).await?)
        };
        Ok((
            SelectionWitness {
                model: ObjectRef {
                    bus: model.name,
                    path: model.path,
                },
                kind,
                fingerprint,
                surface_id: proof.id,
                window_id: window["id"].as_str().unwrap().to_owned(),
                client_id: window["native_client_token"].as_str().unwrap().to_owned(),
            },
            label,
        ))
    }

    pub(crate) async fn enrich(
        conn: &AccessibilityConnection,
        nodes: &mut [AtspiNode],
        pid: u32,
        token: u64,
    ) {
        for node in nodes {
            if node.in_web_content
                || !matches!(node.role.as_str(), "toggle button" | "list item" | "row")
            {
                continue;
            }
            let Some(reference) = node.object_ref.as_ref() else {
                continue;
            };
            let raw = RawObjectRef {
                name: reference.bus.clone(),
                path: reference.path.clone(),
            };
            if let Ok((witness, label)) = observe(conn, &raw, pid, token, false).await {
                node.selection_model = Some(witness);
                if node.role == "row" {
                    node.selected = match accessible_for(conn, &raw).await {
                        Ok(acc) => call(acc.get_state())
                            .await
                            .and_then(|v| v.ok())
                            .map(|states| states.contains(State::Selected)),
                        Err(_) => None,
                    };
                }
                if matches!(node.role.as_str(), "list item" | "row") {
                    node.name = Some(label);
                    node.actions.clear();
                    let available: Result<bool> = async {
                        let acc = accessible_for(conn, &raw).await?;
                        let metadata = attrs(&acc).await?;
                        if metadata.get("gtk:list-item-selectable").map(String::as_str)
                            != Some("true")
                            || metadata
                                .get("gtk:list-item-activatable")
                                .map(String::as_str)
                                != Some("true")
                        {
                            return Ok(false);
                        }
                        match item_label(conn, &raw, true).await {
                            Ok(_) => Ok(true),
                            Err(error)
                                if error.to_string() == "selection item or descendant disabled" =>
                            {
                                Ok(false)
                            }
                            Err(error) => Err(error),
                        }
                    }
                    .await;
                    match available {
                        Ok(enabled) => {
                            node.enabled = Some(enabled);
                            if enabled {
                                node.actions.push("click".to_owned());
                            }
                        }
                        Err(_) => {
                            node.enabled = None;
                            node.selection_model = None;
                        }
                    }
                } else {
                    node.value = Some(label);
                }
            }
        }
    }

    pub(crate) async fn validate(
        conn: &AccessibilityConnection,
        element: &crate::atspi::cache::CachedElement,
        pid: u32,
        token: u64,
    ) -> Result<(f64, f64, u32, u32)> {
        let expected = element
            .selection_model
            .as_ref()
            .ok_or_else(|| anyhow!("selection model was not observed"))?;
        let reference = element
            .object_ref
            .as_ref()
            .ok_or_else(|| anyhow!("selection object absent"))?;
        let raw = RawObjectRef {
            name: reference.bus.clone(),
            path: reference.path.clone(),
        };
        let (current, _) = observe(conn, &raw, pid, token, true).await?;
        anyhow::ensure!(
            &current == expected,
            "selection model/item identity changed; observe again"
        );
        // Re-prove the cached accessibility frame against the current exact native
        // scope, including the highest mapped popup ancestor, before input.
        let app = resolve_app_for_pid(conn, pid, 0)
            .await?
            .ok_or_else(|| anyhow!("selection app lost"))?;
        let seeds: Vec<RawObjectRef> = match app.children {
            Some(v) => v,
            None => call(app.app.get_children())
                .await
                .ok_or_else(|| anyhow!("selection app timeout"))??
                .iter()
                .filter_map(RawObjectRef::from_atspi)
                .collect(),
        };
        let seeds = scope_seeds(conn, pid, token, &seeds).await?;
        let ordinal = resolve_kwin_frame(conn, pid, token, &seeds)
            .await
            .ok_or_else(|| anyhow!("selection frame ambiguous"))?;
        let frame = identity_ref(conn, &seeds[ordinal], &mut std::collections::HashMap::new())
            .await
            .ok_or_else(|| anyhow!("selection frame owner absent"))?;
        anyhow::ensure!(
            frame.name == element.identity.frame_bus_name
                && frame.path == element.identity.frame_path,
            "selection frame changed"
        );
        let mut ancestor = raw.clone();
        let mut matched = false;
        for _ in 0..64 {
            if ancestor.name == frame.name && ancestor.path == frame.path {
                matched = true;
                break;
            }
            ancestor = parent(conn, &ancestor).await?;
        }
        anyhow::ensure!(matched, "selection left observed frame");
        let acc = accessible_for(conn, &raw).await?;
        anyhow::ensure!(
            call(acc.get_role_name())
                .await
                .ok_or_else(|| anyhow!("selection role timeout"))??
                == element.role,
            "selection role changed"
        );
        let windows = call(crate::wayland::kwin_mvp::owned_native_windows(pid))
            .await
            .ok_or_else(|| anyhow!("native surfaces timeout"))??;
        control_project(&attrs(&acc).await?, &windows, token)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use serde_json::json;
        #[test]
        fn column_rows_require_versioned_item_and_model_identity() {
            let mut metadata = Attributes::from([
                (
                    "gtk:column-row-contract".to_owned(),
                    "rendered-string-rows-v1".to_owned(),
                ),
                ("gtk:column-row-model-signature".to_owned(), "a".repeat(64)),
                (
                    "gtk:column-row-identity".to_owned(),
                    "2:15:15:0:7:".to_owned(),
                ),
            ]);
            assert!(column_identity(&metadata).is_ok());
            for identity in [
                "128:15:15:0:7:",
                "2:0:15:0:7:",
                "2:15:0:0:7:",
                "2:15:15:0:65537:",
                "2:15:15:0:",
            ] {
                metadata.insert("gtk:column-row-identity".to_owned(), identity.to_owned());
                assert!(column_identity(&metadata).is_err(), "{identity}");
            }
            metadata.insert(
                "gtk:column-row-identity".to_owned(),
                "2:15:15:0:7:".to_owned(),
            );
            metadata.insert("gtk:column-row-contract".to_owned(), "unknown".to_owned());
            assert!(column_identity(&metadata).is_err());
            metadata.insert(
                "gtk:column-row-contract".to_owned(),
                "rendered-string-rows-v1".to_owned(),
            );
            metadata.insert("gtk:column-row-model-signature".to_owned(), "A".repeat(64));
            assert!(column_identity(&metadata).is_err());
        }

        fn proof() -> Surface {
            Surface {
                id: 70,
                size: (460, 350),
                rect: (20, 126, 420, 22),
            }
        }
        fn window() -> serde_json::Value {
            json!({"token":5,"native_surface_id":70,"native":true,"shown":true,"minimized":false,
        "on_current_activity":true,"on_current_desktop":true,"transform":0,"scale":1.6,"buffer":[490.,288.5,460.,350.],
        "client":[490.,288.5,460.,350.],"id":"root","native_client_token":"client-one","popup":false})
        }
        #[test]
        fn same_pid_resource_alias_refuses_even_with_a_unique_requested_token() {
            let one = window();
            let mut two = window();
            two["token"] = json!(6);
            two["id"] = json!("another");
            two["native_client_token"] = json!("client-two");
            assert_eq!(
                native_surface(&[one, two], 5, &proof())
                    .unwrap_err()
                    .to_string(),
                "native surface identity unavailable or ambiguous"
            );
        }
        #[test]
        fn mismatched_surface_dimensions_and_native_token_refuse_exactly() {
            let mut one = window();
            one["buffer"][2] = json!(462.);
            assert_eq!(
                native_surface(&[one], 5, &proof()).unwrap_err().to_string(),
                "native surface dimensions disagree"
            );
            assert_eq!(
                native_surface(&[window()], 6, &proof())
                    .unwrap_err()
                    .to_string(),
                "native selection target changed or hidden"
            );
        }
        #[test]
        fn popup_requires_its_actual_parent_and_root_client() {
            let root = window();
            let mut popup = window();
            popup["token"] = json!(6);
            popup["id"] = json!("popup");
            popup["native_surface_id"] = json!(90);
            popup["popup"] = json!(true);
            popup["transient_for"] = json!("root");
            popup["control_root"] = json!("root");
            popup["native_client_token"] = json!("other-client");
            let mut p = proof();
            p.id = 90;
            assert_eq!(
                native_surface(&[root, popup], 6, &p)
                    .unwrap_err()
                    .to_string(),
                "native popup client/root changed"
            );
        }
        #[test]
        fn native_buffer_projection_and_control_client_coordinates_are_distinct() {
            let metadata = Attributes::from([
                (
                    "gtk:component-surface-contract".into(),
                    "wayland-widget-v1".into(),
                ),
                ("gtk:wayland-surface-id".into(), "70".into()),
                ("gtk:wayland-surface-size".into(), "460,350".into()),
                (
                    "gtk:component-surface-extents".into(),
                    "20,126,420,22".into(),
                ),
            ]);
            assert_eq!(
                project(&metadata, &[window()], 5).unwrap(),
                (510., 414.5, 420, 22)
            );
            assert_eq!(
                control_project(&metadata, &[window()], 5).unwrap(),
                (20., 126., 420, 22)
            );
        }
        #[test]
        fn root_only_geometry_never_proves_selection_surface() {
            let mut a = Attributes::new();
            a.insert(
                "gtk:component-window-extents".into(),
                "widget-root-v1".into(),
            );
            assert_eq!(
                surface(&a).unwrap_err().to_string(),
                "selection surface contract absent"
            );
        }
        #[test]
        fn selected_and_focused_changes_do_not_mutate_model_states_but_disabled_does() {
            let enabled = StateSet::from(State::Enabled)
                | StateSet::from(State::Sensitive)
                | StateSet::from(State::Showing)
                | StateSet::from(State::Selectable);
            assert_eq!(
                stable_states(&enabled),
                stable_states(
                    &(enabled | StateSet::from(State::Selected) | StateSet::from(State::Focused))
                )
            );
            assert_ne!(
                stable_states(&enabled),
                stable_states(&StateSet::from(State::Showing))
            );
        }
    }
}
