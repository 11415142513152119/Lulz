use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::core::error::Result;
use crate::utils;

/// Operator-facing presentation density. `Skid UI` is the reduced, task-first
/// shell; `LulzSec` is the dense technical console. The value is persisted as a
/// string so an unknown value can fall back without discarding the whole config.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiMode {
    Skid,
    LulzSec,
}

impl UiMode {
    pub const fn slug(self) -> &'static str {
        match self {
            UiMode::Skid => "skid",
            UiMode::LulzSec => "lulzsec",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            UiMode::Skid => "Skid UI",
            UiMode::LulzSec => "LulzSec",
        }
    }

    pub const fn detail(self) -> &'static str {
        match self {
            UiMode::Skid => "simple task-first shell · large type · fewer panels",
            UiMode::LulzSec => "dense operator console · signal rail · animated identity",
        }
    }

    pub const fn is_advanced(self) -> bool {
        matches!(self, UiMode::LulzSec)
    }

    /// Accepts the stored slugs and a few natural-language aliases.
    pub fn parse(value: &str) -> Option<Self> {
        let normalized = value.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "skid" | "skid ui" | "skidui" | "simple" | "basic" => Some(UiMode::Skid),
            "lulzsec" | "lulz sec" | "lulzsec ui" | "advanced" | "full" => Some(UiMode::LulzSec),
            _ => None,
        }
    }
}

/// Persisted application configuration. Unknown/missing fields fall back to defaults,
/// and out-of-range values are clamped (with a note) during load.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub accent: String,
    /// Presentation package: `skid` or `lulzsec`; see [`UiMode`].
    pub ui_mode: String,
    pub scanlines: bool,
    pub noise: bool,
    pub glitch: bool,
    pub reduced_motion: bool,
    pub animation_fps: u32,
    pub max_concurrent_jobs: usize,
    /// Maximum number of operations kept in the in-memory history.
    pub job_history: usize,
    pub log_level: String,
    pub log_retention: usize,
    pub connect_timeout_ms: u64,
    /// Maximum HTTP redirect hops followed by a header audit (0 disables following).
    pub max_redirects: usize,
    pub max_scan_ports: usize,
    pub max_scan_concurrency: usize,
    pub authorized_targets: Vec<String>,
    pub allow_loopback: bool,
    pub export_dir: Option<String>,
    pub dns_resolver: Option<String>,
    /// Optional image used as the mask base texture; `None` uses the bundled one.
    pub mask_texture: Option<String>,
    /// Draws the base texture behind the ASCII animation when it loaded.
    pub mask_texture_layer: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            accent: "#A6C8A0".to_string(),
            ui_mode: UiMode::LulzSec.slug().to_string(),
            scanlines: true,
            noise: true,
            glitch: true,
            reduced_motion: false,
            animation_fps: 30,
            max_concurrent_jobs: 3,
            job_history: 250,
            log_level: "info".to_string(),
            log_retention: 4000,
            connect_timeout_ms: 1200,
            max_redirects: 3,
            max_scan_ports: 512,
            max_scan_concurrency: 24,
            authorized_targets: Vec::new(),
            allow_loopback: true,
            export_dir: None,
            dns_resolver: None,
            mask_texture: None,
            mask_texture_layer: true,
        }
    }
}

impl AppConfig {
    /// Loads config, writing defaults on first run. Returns a human-readable note
    /// when the stored file could not be used as-is.
    pub fn load(path: &Path) -> (Self, Option<String>) {
        match std::fs::read_to_string(path) {
            Ok(text) => match serde_json::from_str::<AppConfig>(&text) {
                Ok(mut cfg) => {
                    let note = cfg.normalize();
                    (cfg, note)
                }
                Err(err) => (
                    AppConfig::default(),
                    Some(format!(
                        "config could not be parsed ({err}); defaults loaded"
                    )),
                ),
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let cfg = AppConfig::default();
                if let Err(write_err) = cfg.save(path) {
                    return (
                        cfg,
                        Some(format!("default config could not be written ({write_err})")),
                    );
                }
                (cfg, None)
            }
            Err(err) => (
                AppConfig::default(),
                Some(format!("config could not be read ({err}); defaults loaded")),
            ),
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, serde_json::to_string_pretty(self)?)?;
        Ok(())
    }

    /// Clamps out-of-range settings in place. Returns a note describing any change.
    pub fn normalize(&mut self) -> Option<String> {
        let mut notes: Vec<&str> = Vec::new();

        // Earlier builds shipped a neon green and then a bone accent; migrate both
        // so an existing config picks up the current subtle sage without a warning.
        if self.accent.eq_ignore_ascii_case("#8aff80")
            || self.accent.eq_ignore_ascii_case("#efe9de")
        {
            self.accent = AppConfig::default().accent;
            notes.push("accent migrated from an earlier default");
        }

        if utils::parse_hex_color(&self.accent).is_none() {
            self.accent = AppConfig::default().accent;
            notes.push("accent reset to default");
        }

        match UiMode::parse(&self.ui_mode) {
            Some(mode) => {
                if self.ui_mode != mode.slug() {
                    self.ui_mode = mode.slug().to_string();
                    notes.push("ui mode normalized to its canonical slug");
                }
            }
            None => {
                self.ui_mode = AppConfig::default().ui_mode;
                notes.push("ui mode reset to lulzsec");
            }
        }

        let fps = self.animation_fps.clamp(8, 60);
        if fps != self.animation_fps {
            self.animation_fps = fps;
            notes.push("animation fps clamped to 8..=60");
        }

        let jobs = self.max_concurrent_jobs.clamp(1, 8);
        if jobs != self.max_concurrent_jobs {
            self.max_concurrent_jobs = jobs;
            notes.push("concurrent jobs clamped to 1..=8");
        }

        let history = self.job_history.clamp(25, 2000);
        if history != self.job_history {
            self.job_history = history;
            notes.push("operation history clamped to 25..=2000");
        }

        let timeout = self.connect_timeout_ms.clamp(100, 30_000);
        if timeout != self.connect_timeout_ms {
            self.connect_timeout_ms = timeout;
            notes.push("connect timeout clamped to 100..=30000 ms");
        }

        let ports = self.max_scan_ports.clamp(1, 4096);
        if ports != self.max_scan_ports {
            self.max_scan_ports = ports;
            notes.push("scan port budget clamped to 1..=4096");
        }

        let conc = self.max_scan_concurrency.clamp(1, 256);
        if conc != self.max_scan_concurrency {
            self.max_scan_concurrency = conc;
            notes.push("scan concurrency clamped to 1..=256");
        }

        let redirects = self.max_redirects.min(5);
        if redirects != self.max_redirects {
            self.max_redirects = redirects;
            notes.push("redirect limit clamped to 0..=5");
        }

        let retention = self.log_retention.clamp(200, 100_000);
        if retention != self.log_retention {
            self.log_retention = retention;
            notes.push("log retention clamped to 200..=100000");
        }

        if !matches!(
            self.log_level.to_ascii_lowercase().as_str(),
            "trace" | "debug" | "info" | "warn" | "error"
        ) {
            self.log_level = AppConfig::default().log_level;
            notes.push("log level reset to info");
        }

        if notes.is_empty() {
            None
        } else {
            Some(notes.join("; "))
        }
    }

    pub fn ui_mode(&self) -> UiMode {
        UiMode::parse(&self.ui_mode).unwrap_or(UiMode::LulzSec)
    }

    pub fn resolved_export_dir(&self, paths: &crate::core::paths::AppPaths) -> std::path::PathBuf {
        crate::core::paths::reports_dir(paths, self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrates_earlier_accent_defaults_to_sage() {
        for legacy in ["#8AFF80", "#EFE9DE"] {
            let mut cfg = AppConfig {
                accent: legacy.to_string(),
                ..AppConfig::default()
            };
            assert!(cfg.normalize().is_some());
            assert_eq!(cfg.accent, AppConfig::default().accent);
        }
    }

    #[test]
    fn parses_and_normalises_ui_mode_aliases() {
        assert_eq!(UiMode::parse("Skid UI"), Some(UiMode::Skid));
        assert_eq!(UiMode::parse(" advanced "), Some(UiMode::LulzSec));
        assert_eq!(UiMode::parse("nonsense"), None);

        let mut cfg = AppConfig {
            ui_mode: "SkidUI".to_string(),
            ..AppConfig::default()
        };
        assert!(cfg.normalize().is_some());
        assert_eq!(cfg.ui_mode, "skid");
        assert_eq!(cfg.ui_mode(), UiMode::Skid);

        let mut broken = AppConfig {
            ui_mode: "wizard".to_string(),
            ..AppConfig::default()
        };
        assert!(broken.normalize().is_some());
        assert_eq!(broken.ui_mode(), UiMode::LulzSec);
    }

    #[test]
    fn keeps_an_operator_chosen_accent() {
        let mut cfg = AppConfig {
            accent: "#9AA7FF".to_string(),
            ..AppConfig::default()
        };
        assert!(cfg.normalize().is_none());
        assert_eq!(cfg.accent, "#9AA7FF");
    }
}
