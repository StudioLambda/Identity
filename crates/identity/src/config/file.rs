//! The settings file, which [`super::CONFIG`] names.
//!
//! It is TOML, and holds the same settings as the environment under the same names, in lower
//! case and without `IDENTITY_`: `primary_color = "#4f46e5"` is `IDENTITY_PRIMARY_COLOR`. So
//! there is one list of settings, whichever way they come in, and one text for each value.

use std::collections::BTreeMap;
use std::path::Path;

use super::CONFIG;
use super::InvalidError;

/// What the name of every variable starts with.
const PREFIX: &str = "IDENTITY_";

/// The settings of a file, by the name of their variable, with the text the variable would have.
#[derive(Debug, Default)]
pub(super) struct File(BTreeMap<String, String>);

/// Provides reading a file and looking a setting up in it.
impl File {
    /// Reads the file at `path`. A name that is no setting is refused, because it is a typo
    /// that would otherwise go unnoticed.
    pub(super) fn read(path: &Path) -> Result<Self, InvalidError> {
        let text = std::fs::read_to_string(path).map_err(|error| {
            InvalidError::new(
                CONFIG,
                format!("cannot be read: {}: {error}", path.display()),
            )
        })?;

        Self::parse(&text)
    }

    /// Reads the text of a file.
    fn parse(text: &str) -> Result<Self, InvalidError> {
        // The error of the parser shows the line at fault, which can hold a secret.
        let table: toml::Table = text.parse().map_err(|error: toml::de::Error| {
            let line = error
                .span()
                .and_then(|span| text.get(..span.start))
                .map_or(1, |before| before.matches('\n').count() + 1);
            let reason = format!("is not TOML at line {line}: {}", error.message());

            InvalidError::new(CONFIG, reason)
        })?;

        table
            .into_iter()
            .map(|(name, value)| entry(&name, &value))
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// Returns the text of a setting, by the name of its variable.
    pub(super) fn get(&self, variable: &str) -> Option<String> {
        self.0.get(variable).cloned()
    }
}

/// Turns one line of the file into a variable and its text.
fn entry(name: &str, value: &toml::Value) -> Result<(String, String), InvalidError> {
    let variable = format!("{PREFIX}{}", name.to_ascii_uppercase());
    let is_setting = name == name.to_ascii_lowercase() && super::NAMES.contains(&variable.as_str());

    if !is_setting {
        return Err(InvalidError::new(
            CONFIG,
            format!("has `{name}`, which is not a setting"),
        ));
    }

    let text = text_of(value).ok_or_else(|| {
        let reason = format!(
            "has a `{name}` that is not a text, a whole number, true, false or a list of texts"
        );

        InvalidError::new(CONFIG, reason)
    })?;

    Ok((variable, text))
}

/// Returns a value as its variable would have it. A list has one entry in each line.
fn text_of(value: &toml::Value) -> Option<String> {
    match value {
        toml::Value::String(text) => Some(text.clone()),
        toml::Value::Integer(number) => Some(number.to_string()),
        toml::Value::Boolean(flag) => Some(flag.to_string()),
        toml::Value::Array(entries) => {
            let entries: Option<Vec<&str>> = entries.iter().map(toml::Value::as_str).collect();

            entries.map(|entries| entries.join("\n"))
        }
        _ => None,
    }
}
