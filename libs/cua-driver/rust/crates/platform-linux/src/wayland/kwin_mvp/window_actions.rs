// SPDX-License-Identifier: MIT

//! The public window list with exact logical geometry.
use super::{proxy, runtime, state};
use cua_driver_core::{
    window_control::refusal,
    window_control::{Answer, Refusal},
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
        let windows = snapshot["windows"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("missing native windows"))?;
        let mut records = Vec::new();
        for w in windows {
            if args.get("pid").is_some() && w["pid"] != args["pid"] {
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
        Ok::<_, anyhow::Error>(records)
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
