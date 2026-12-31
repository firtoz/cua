// SPDX-License-Identifier: MIT

//! Saved defaults for window-control reservations: whether the user keeps using
//! a reserved window, and whether its card is drawn. Read at every acquire, so
//! a change applies to the next reservation without restarting the driver.

use crate::config_file::{self, read_config_value};
use serde_json::{json, Map, Value};

pub const SHARING_KEY: &str = "window_sharing";
pub const CARD_KEY: &str = "cursor.card";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WindowSharing {
    #[default]
    Shared,
    Exclusive,
}

impl WindowSharing {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shared => "shared",
            Self::Exclusive => "exclusive",
        }
    }

    /// `null` and `default` mean the built-in default.
    pub fn parse(value: &Value) -> Result<Option<Self>, String> {
        match value.as_str() {
            Some("shared") => Ok(Some(Self::Shared)),
            Some("exclusive") => Ok(Some(Self::Exclusive)),
            Some("default") => Ok(None),
            None if value.is_null() => Ok(None),
            _ => Err(format!(
                "{SHARING_KEY} must be shared, exclusive or default, got {value}"
            )),
        }
    }
}

fn parse_card(value: &Value) -> Result<Option<bool>, String> {
    match value.as_str() {
        Some("on") => Ok(Some(true)),
        Some("off") => Ok(Some(false)),
        Some("default") => Ok(None),
        None if value.is_null() || value.is_boolean() => Ok(value.as_bool()),
        _ => Err(format!(
            "{CARD_KEY} must be on, off or default, got {value}"
        )),
    }
}

/// An invalid saved value is logged and ignored, never fatal.
fn saved_or_default<T: Default>(
    saved: Option<Value>,
    parse: fn(&Value) -> Result<Option<T>, String>,
) -> Option<T> {
    parse(&saved?).unwrap_or_else(|error| {
        tracing::warn!("ignoring saved setting: {error}");
        None
    })
}

/// A per-call value wins over the saved default.
pub fn sharing(requested: Option<&Value>) -> Result<WindowSharing, String> {
    Ok(
        match requested.map(WindowSharing::parse).transpose()?.flatten() {
            Some(mode) => mode,
            None => saved_or_default(read_config_value(SHARING_KEY), WindowSharing::parse)
                .unwrap_or_default(),
        },
    )
}

pub fn card_enabled() -> bool {
    let saved = read_config_value("cursor").and_then(|cursor| cursor.get("card").cloned());
    saved_or_default(saved, parse_card).unwrap_or(true)
}

pub fn config_schema_properties() -> Map<String, Value> {
    let mut properties = Map::new();
    properties.insert(
        SHARING_KEY.into(),
        json!({"type":"string","enum":["shared","exclusive","default"],
            "description":"Reserved windows on KWin. shared (default): the user keeps clicking and typing in the window; the agent waits while they do. exclusive: the user's clicks and keys are blocked until they take over. Applies to the next reservation."}),
    );
    properties.insert(
        CARD_KEY.into(),
        json!({"type":"string","enum":["on","off","default"],
            "description":"Card with Take over and Stop task beside a reserved window on KWin. on (default). off: no card; Ctrl+Alt+Esc still takes over, and a paused or blocked window keeps its card. Applies to the next reservation."}),
    );
    properties
}

pub fn check_config_args(args: &Value) -> Result<(), String> {
    args.get(SHARING_KEY)
        .map(WindowSharing::parse)
        .transpose()?;
    args.get(CARD_KEY).map(parse_card).transpose()?;
    Ok(())
}

pub fn apply_config_args(args: &Value) -> Result<Vec<String>, String> {
    let sharing = args
        .get(SHARING_KEY)
        .map(WindowSharing::parse)
        .transpose()?;
    let card = args.get(CARD_KEY).map(parse_card).transpose()?;
    let mut written = Vec::new();
    if sharing.is_none() && card.is_none() {
        return Ok(written);
    }
    config_file::update(|config| {
        if let Some(mode) = sharing {
            config.insert(SHARING_KEY.into(), json!(mode.map(WindowSharing::as_str)));
            written.push(format!(
                "{SHARING_KEY}={}",
                mode.unwrap_or_default().as_str()
            ));
        }
        if let Some(card) = card {
            let cursor = with_card(config.remove("cursor"), card);
            config.insert("cursor".into(), cursor);
            written.push(format!(
                "{CARD_KEY}={}",
                if card.unwrap_or(true) { "on" } else { "off" }
            ));
        }
    })?;
    Ok(written)
}

fn with_card(cursor: Option<Value>, card: Option<bool>) -> Value {
    let mut cursor = cursor.filter(Value::is_object).unwrap_or_else(|| json!({}));
    let object = cursor.as_object_mut().expect("cursor is an object");
    match card {
        Some(card) => object.insert("card".into(), json!(card)),
        None => object.remove("card"),
    };
    cursor
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_parse_and_bad_ones_are_refused() {
        assert_eq!(WindowSharing::default(), WindowSharing::Shared);
        assert_eq!(
            sharing(Some(&json!("exclusive"))).unwrap(),
            WindowSharing::Exclusive
        );
        assert_eq!(WindowSharing::parse(&json!("default")).unwrap(), None);
        assert_eq!(parse_card(&json!("off")).unwrap(), Some(false));
        assert_eq!(parse_card(&json!(true)).unwrap(), Some(true));
        for bad in [json!("both"), json!(1), json!(true)] {
            assert!(WindowSharing::parse(&bad).is_err());
        }
        assert!(check_config_args(&json!({"cursor.card":"maybe"})).is_err());
        assert!(check_config_args(&json!({"cursor.card":"on","window_sharing":"shared"})).is_ok());
    }

    #[test]
    fn an_invalid_saved_value_falls_back_to_the_default() {
        assert_eq!(
            saved_or_default(Some(json!("nope")), WindowSharing::parse),
            None
        );
        assert_eq!(saved_or_default(None, parse_card), None);
    }

    #[test]
    fn the_card_keeps_the_other_cursor_settings() {
        let saved = json!({"badges":"off"});
        assert_eq!(
            with_card(Some(saved.clone()), Some(false)),
            json!({"badges":"off","card":false})
        );
        assert_eq!(
            with_card(Some(json!({"badges":"off","card":false})), None),
            saved
        );
        assert_eq!(with_card(None, Some(true)), json!({"card":true}));
    }
}
