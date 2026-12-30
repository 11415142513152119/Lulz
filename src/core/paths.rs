use std::path::PathBuf;

/// On-disk locations owned by the application.
#[derive(Clone, Debug)]
pub struct AppPaths {
    pub root: PathBuf,
    pub config: PathBuf,
    pub reports: PathBuf,
}

impl AppPaths {
    pub fn resolve() -> Self {
        let root = data_root();
        Self {
            config: root.join("config.json"),
            reports: root.join("reports"),
            root,
        }
    }

    pub fn ensure(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.reports)?;
        if let Some(parent) = self.config.parent() {
            std::fs::create_dir_all(parent)?;
        }
        Ok(())
    }
}

/// `LULZ_DATA_DIR` overrides the default location (used by tests).
pub const PORTABLE_DIR: &str = "LULZ-data";

/// Directory used by `--portable`, kept beside the executable so a staged ZIP
/// can be moved as one unit without touching `%APPDATA%`.
pub fn portable_data_dir(exe: &std::path::Path) -> PathBuf {
    exe.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."))
        .join(PORTABLE_DIR)
}

/// `LULZ_DATA_DIR` overrides the default location.
fn data_root() -> PathBuf {
    if let Some(dir) = std::env::var_os("LULZ_DATA_DIR") {
        return PathBuf::from(dir);
    }
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return PathBuf::from(appdata).join("LULZ");
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            return PathBuf::from(xdg).join("LULZ");
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(".config").join("LULZ");
        }
    }
    PathBuf::from(".lulz")
}

/// Directory reports are written to: the configured export directory, or the default one.
pub fn reports_dir(paths: &AppPaths, cfg: &crate::core::config::AppConfig) -> PathBuf {
    match cfg.export_dir.as_deref().map(str::trim) {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => paths.reports.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_data_stays_next_to_the_executable() {
        let dir = portable_data_dir(std::path::Path::new("C:/tools/LULZ/LULZ.exe"));
        assert_eq!(dir, std::path::PathBuf::from("C:/tools/LULZ/LULZ-data"));
        assert_eq!(
            portable_data_dir(std::path::Path::new("LULZ.exe")),
            std::path::PathBuf::from("./LULZ-data")
        );
    }
}
