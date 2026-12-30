use std::collections::BTreeMap;

use crate::core::{Error, Result};

/// Raw module parameters. Values are stored as strings and parsed on demand so the
/// UI can render generic forms for any module.
#[derive(Clone, Debug, Default)]
pub struct Params {
    values: BTreeMap<String, String>,
}

impl Params {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, key: &str, value: impl Into<String>) {
        self.values.insert(key.to_string(), value.into());
    }

    pub fn with(mut self, key: &str, value: impl Into<String>) -> Self {
        self.set(key, value);
        self
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }

    /// Trimmed, non-empty value or an error naming the parameter.
    pub fn str(&self, key: &str) -> Result<&str> {
        match self.get(key).map(str::trim) {
            Some(value) if !value.is_empty() => Ok(value),
            _ => Err(Error::bad(key, "a value is required")),
        }
    }

    pub fn opt(&self, key: &str) -> Option<&str> {
        self.get(key).map(str::trim).filter(|v| !v.is_empty())
    }

    pub fn u64v(&self, key: &str) -> Result<u64> {
        let raw = self.str(key)?;
        raw.parse::<u64>()
            .map_err(|_| Error::bad(key, format!("`{raw}` is not a non-negative integer")))
    }

    pub fn u16v(&self, key: &str) -> Result<u16> {
        let value = self.u64v(key)?;
        u16::try_from(value)
            .map_err(|_| Error::bad(key, format!("`{value}` does not fit in 0..=65535")))
    }

    pub fn boolv(&self, key: &str) -> Result<bool> {
        let raw = self.str(key)?;
        match raw.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => Err(Error::bad(key, format!("`{raw}` is not a boolean"))),
        }
    }

    pub fn bool_or(&self, key: &str, default: bool) -> bool {
        self.boolv(key).unwrap_or(default)
    }

    pub fn u64_or(&self, key: &str, default: u64) -> u64 {
        self.u64v(key).unwrap_or(default)
    }

    /// Splits a comma/space/semicolon separated list, dropping empty items.
    pub fn list(&self, key: &str) -> Vec<String> {
        self.opt(key)
            .map(|raw| {
                raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
                    .map(str::trim)
                    .filter(|part| !part.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// All values in key order, for preset editing and persistence.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.values
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
    }

    /// Stable JSON object used by saved presets. Invalid maps are impossible here.
    pub fn to_json(&self) -> String {
        serde_json::to_string(&self.values).unwrap_or_else(|_| "{}".to_string())
    }

    /// Reads a JSON map, treating malformed or non-string entries as absent.
    pub fn from_json(raw: &str) -> Self {
        let values = serde_json::from_str::<BTreeMap<String, String>>(raw).unwrap_or_default();
        Self { values }
    }

    /// True for keys that carry credentials or signing material. These values are
    /// never written to the preset table and are redacted from one-line summaries.
    pub fn is_sensitive_key(key: &str) -> bool {
        let key = key.to_ascii_lowercase();
        key == "key"
            || key.contains("secret")
            || key.contains("token")
            || key.contains("password")
            || key.contains("passphrase")
            || key.contains("api_key")
            || key.contains("apikey")
            || key.ends_with("_key")
    }

    /// Copy without credential-like values, used before persisting a preset.
    pub fn redacted(&self) -> Self {
        Self {
            values: self
                .values
                .iter()
                .filter(|(key, _)| !Self::is_sensitive_key(key))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        }
    }

    /// Compact one-line summary used in job rows.
    pub fn summary(&self) -> String {
        let parts: Vec<String> = self
            .iter()
            .filter(|(_, v)| !v.trim().is_empty())
            .map(|(k, v)| {
                if Self::is_sensitive_key(k) {
                    format!("{k}=<hidden>")
                } else {
                    format!("{k}={}", truncate_value(v))
                }
            })
            .collect();
        if parts.is_empty() {
            "no parameters".to_string()
        } else {
            parts.join(", ")
        }
    }
}

fn truncate_value(value: &str) -> String {
    let flat = value.replace(['\n', '\r'], " ");
    if flat.chars().count() > 48 {
        let mut cut: String = flat.chars().take(45).collect();
        cut.push_str("...");
        cut
    } else {
        flat
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_numbers_and_rejects_garbage() {
        let params = Params::new()
            .with("port", "443")
            .with("empty", "  ")
            .with("choice", "cpu");
        assert_eq!(params.u16v("port").unwrap(), 443);
        assert!(params.u16v("choice").is_err());
        assert!(params.str("empty").is_err());
        assert_eq!(params.u16v("port").unwrap(), 443);
    }

    #[test]
    fn parses_booleans_and_lists() {
        let params = Params::new()
            .with("deep", "YES")
            .with("ports", "22, 80;443 8080");
        assert!(params.boolv("deep").unwrap());
        assert_eq!(params.list("ports"), vec!["22", "80", "443", "8080"]);
        assert!(params.bool_or("missing", true));
    }

    #[test]
    fn sensitive_values_are_redacted() {
        let params = Params::new()
            .with("target", "10.0.0.1")
            .with("secret", "hunter2")
            .with("api_key", "abc");
        assert_eq!(params.redacted().get("target"), Some("10.0.0.1"));
        assert!(params.redacted().get("secret").is_none());
        assert!(Params::is_sensitive_key("token"));
        assert!(!Params::is_sensitive_key("target"));
        let summary = params.summary();
        assert!(summary.contains("target=10.0.0.1"));
        assert!(!summary.contains("hunter2"));
        assert!(summary.contains("<hidden>"));
    }

    #[test]
    fn json_round_trips_and_rejects_garbage() {
        let params = Params::new().with("target", "10.0.0.1").with("port", "443");
        let decoded = Params::from_json(&params.to_json());
        assert_eq!(decoded.get("target"), Some("10.0.0.1"));
        assert_eq!(decoded.get("port"), Some("443"));
        assert!(Params::from_json("not json").get("target").is_none());
        assert!(Params::from_json("[1,2]").get("target").is_none());
    }
}
