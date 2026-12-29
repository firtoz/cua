// SPDX-License-Identifier: MIT

//! The public window list with exact logical geometry.
use super::{proxy, runtime, state};
use cua_driver_core::{
    tool_args::app_filter_matches,
    window_control::{refusal, Answer, Refusal},
};
use serde_json::{json, Value};
use std::time::Duration;

/// Keeps the frame's fractional logical geometry, which the integer
/// `WindowInfo` rounds away.
pub async fn list_window_records(args: &Value) -> Result<Answer, Refusal> {
    let operation = async {
        let conn = runtime::attested().await?;
        let p = proxy(&conn).await?;
        let snapshot = state(&p).await?;
        records(&snapshot, args)
    };
    match tokio::time::timeout(Duration::from_secs(3), operation).await {
        Ok(Ok(records)) => {
            let (desktop, backend) = runtime::labels();
            Ok(Answer::new(format!("Found {} windows in the selected {desktop} compositor; precise bounds are logical outer-frame desktop coordinates.",records.len()),
                json!({"windows":records,"backend":backend})))
        }
        Ok(Err(e)) => Err(refusal(
            "kwin_window_observation_unavailable",
            &e.to_string(),
        )),
        Err(_) => Err(refusal(
            "kwin_window_observation_unavailable",
            "Native observation timed out",
        )),
    }
}

fn records(snapshot: &Value, args: &Value) -> anyhow::Result<Vec<Value>> {
    let app = match args.get("app") {
        None | Some(Value::Null) => "",
        Some(value) => value
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("app filter must be a string"))?,
    };
    let windows = snapshot["windows"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("missing native windows"))?;
    let mut records = Vec::new();
    for w in windows {
        if (args.get("pid").is_some() && w["pid"] != args["pid"])
            || !app_filter_matches(app, &[w["app"].as_str().unwrap_or_default()], None)
        {
            continue;
        }
        let visible = w["minimized"] == false
            && w["shown"].as_bool().unwrap_or(true)
            && w["on_current_desktop"].as_bool().unwrap_or(true)
            && w["on_current_activity"].as_bool().unwrap_or(true);
        if args["on_screen_only"] == true && !visible {
            continue;
        }
        let frame = w["frame"]
            .as_array()
            .filter(|f| f.len() == 4)
            .ok_or_else(|| anyhow::anyhow!("invalid native frame"))?;
        records.push(
            json!({"window_id":w["token"],"pid":w["pid"],"app_name":w["app"],"title":w["title"],
            "bounds":{"x":frame[0],"y":frame[1],"width":frame[2],"height":frame[3]},
            "x":frame[0],"y":frame[1],"width":frame[2],"height":frame[3],
            "is_on_screen":visible,"shown":w["shown"],"minimized":w["minimized"],"on_current_desktop":w["on_current_desktop"],"on_current_activity":w["on_current_activity"],"z_index":w["stacking"],"native":w["native"],
            "coordinate_frame":"desktop_logical_outer_frame","output":w["output"],"output_scale":w["scale"]}),
        );
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_compose_without_rounding_kwin_frames() {
        let window = |app, pid, minimized| json!({"app":app,"pid":pid,"minimized":minimized,"frame":[1.75,2,300,200]});
        let snapshot = json!({"windows":[
            window("org.kde.kcalc", 2, false),
            window("org.kde.kcalc", 3, true),
            window("org.kde.kwrite", 4, false)
        ]});
        let list = |args| records(&snapshot, &args).unwrap();
        assert_eq!(list(json!({})).len(), 3);
        assert_eq!(list(json!({"app":" KCalc "})).len(), 2);
        let visible = list(json!({"app":"calc","on_screen_only":true}));
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0]["pid"], 2);
        assert_eq!(visible[0]["bounds"]["x"], 1.75);
        assert!(list(json!({"app":"KCalc","pid":4})).is_empty());
        assert!(list(json!({"app":"missing"})).is_empty());
        assert!(records(&snapshot, &json!({"app":false})).is_err());
    }
}
