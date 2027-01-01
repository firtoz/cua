// SPDX-License-Identifier: MIT
//! A compositor reservation covers one window. Check the resolved batch
//! (including shorthand steps and the final observation) before the first
//! action. A single-use capture can ground that one plan and nothing else.
use super::{batch_error, PlanError, Step, ToolDef};
use crate::capture_registry::{CaptureId, CaptureTarget};
use serde_json::{json, Map, Value};

#[derive(Clone)]
pub(super) struct WindowImage {
    pub id: CaptureId,
    pub target: CaptureTarget,
}

pub(crate) fn describe(tool: &mut ToolDef) {
    let schema = &mut tool.input_schema;
    schema["required"] = json!(["pid", "window_id", "session", "steps"]);
    schema["properties"]["session"] = crate::tool_schema::session_schema();
    schema["properties"]["delivery_mode"]["enum"] = json!(["background"]);
    schema["properties"]
        .as_object_mut()
        .unwrap()
        .remove("foreground_fallback");
    schema["properties"]["capture_id"] = json!({
        "type":"string", "minLength":1,
        "description":"Copy the complete ID from the latest window screenshot, even if the image looks unchanged. Use its pixels. The batch spends this ID once, even on interruption."
    });
    tool.description = "Run 1–64 actions on one controlled window. Set pid, window_id and session once. \
        Use the latest capture_id at the top level for pixel steps. The first edit can change the title. \
        End that batch after one edit (one stroke on a canvas). Stop at a save or layout change too. \
        Use observe:{\"include_screenshot\":true} to check the result and get the next capture_id. \
        Group later strokes in one call, e.g. \
        [{\"click\":{\"x\":5,\"y\":8}},{\"drag\":{\"path\":[[20,50],[40,30],[65,55]]}}]. \
        Each path includes press and release. Stops at the first failure. Inspect the result before \
        continuing and never replay delivered steps.".into();
}

fn check_target(batch: &Value, fields: &Map<String, Value>) -> Result<(), String> {
    for key in ["pid", "window_id", "session"] {
        if fields.get(key).is_some_and(|own| own != &batch[key]) {
            return Err(format!("Every {key} must match the controlled window"));
        }
    }
    if fields.contains_key("target")
        || fields.contains_key("display_id")
        || fields.get("scope").is_some_and(|s| s != "window")
        || fields
            .get("delivery_mode")
            .is_some_and(|d| d != "background")
        || fields
            .get("coordinate_frame")
            .is_some_and(|f| f != "window")
        || fields.contains_key("hold")
        || fields.contains_key("foreground_fallback")
    {
        return Err(
            "Use window-local actions on the controlled target without any foreground fallback"
                .into(),
        );
    }
    Ok(())
}

pub(super) fn check(
    args: &Value,
    steps: &mut [Step],
    observe: Option<&Map<String, Value>>,
) -> Result<Option<WindowImage>, PlanError> {
    let pid = args["pid"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| *n > 1);
    let window_id = args["window_id"].as_u64().filter(|id| *id > 0);
    let (Some(pid), Some(window_id)) = (pid, window_id) else {
        return Err(batch_error("Name one controlled pid and window_id"));
    };
    if args["session"].as_str().is_none_or(str::is_empty)
        || args.get("delivery_mode").is_some_and(|v| v != "background")
        || args.get("foreground_fallback").is_some_and(|v| v != false)
    {
        return Err(batch_error(
            "Use the named control session and background delivery only",
        ));
    }
    if let Some(fields) = observe {
        check_target(args, fields).map_err(batch_error)?;
    }
    let mut image = args.get("capture_id").cloned();
    let mut pixels = false;
    for (index, step) in steps.iter().enumerate() {
        let fields = step.args.as_object().expect("parsed step arguments");
        let invalid = |reason: &str| (Some(index), reason.to_owned());
        check_target(args, fields).map_err(|reason| (Some(index), reason))?;
        let pixel = step.tool == "drag" || fields.contains_key("x") || fields.contains_key("y");
        if pixel
            && (!matches!(step.tool, "click" | "hover" | "scroll" | "drag")
                || fields.contains_key("element_token")
                || fields.contains_key("element_index"))
        {
            return Err(invalid("Use a separate pixel action to target the window"));
        }
        if let Some(id) = fields.get("capture_id") {
            if !pixel || image.as_ref().is_some_and(|bound| bound != id) {
                return Err(invalid("One window image must ground all pixel actions"));
            }
            image = Some(id.clone());
        }
        pixels |= pixel;
    }
    if !pixels && image.is_none() {
        return Ok(None);
    }
    if !pixels {
        return Err(batch_error("A capture needs at least one pixel action"));
    }
    let raw = image
        .as_ref()
        .and_then(Value::as_str)
        .ok_or_else(|| batch_error("Pass a fresh capture_id for pixel steps"))?;
    let id = raw
        .parse::<CaptureId>()
        .map_err(|e| batch_error(e.to_string()))?;
    for step in steps.iter_mut() {
        if step.tool == "drag" || step.args.get("x").is_some() || step.args.get("y").is_some() {
            step.args["capture_id"] = json!(raw);
        }
    }
    Ok(Some(WindowImage {
        id,
        target: CaptureTarget::Window { pid, window_id },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn step(tool: &'static str, args: Value) -> Step {
        Step {
            tool,
            args,
            window: None,
            explicit_window_id: false,
        }
    }
    #[test]
    fn no_action_or_observation_can_leave_the_grant() {
        let scope = json!({"pid":42, "session":"alpha", "window_id":7});
        for other in [
            json!({"pid":50}),
            json!({"window_id":8}),
            json!({"session":"beta"}),
            json!({"target":{"kind":"window","pid":50,"window_id":7}}),
            json!({"display_id":"primary"}),
            json!({"delivery_mode":"foreground"}),
            json!({"coordinate_frame":"desktop"}),
            json!({"scope":"desktop"}),
            json!({"hold":"down"}),
        ] {
            let mut pair = [
                step("press_key", scope.clone()),
                step("click", other.clone()),
            ];
            assert_eq!(check(&scope, &mut pair, None).err().unwrap().0, Some(1));
            assert!(check(&scope, &mut pair[..1], other.as_object()).is_err());
        }
        let mut steps = [
            step("press_key", scope.clone()),
            step("click", json!({"element_token":"s00000001:2"})),
        ];
        assert!(check(&scope, &mut steps, Some(&Map::new()))
            .unwrap()
            .is_none());
    }
    #[test]
    fn refuse_missing_or_mixed_frames_before_sending_anything() {
        let scope = json!({"pid":42, "session":"alpha", "window_id":7});
        let mut steps = [
            step("drag", json!({"path":[[1,0],[2,2]]})),
            step("hover", json!({"x":3,"y":1})),
        ];
        assert!(check(&scope, &mut steps, None).is_err());
        steps[0].args["capture_id"] = json!("first");
        steps[1].args["capture_id"] = json!("second");
        assert_eq!(check(&scope, &mut steps, None).err().unwrap().0, Some(1));
    }
}
