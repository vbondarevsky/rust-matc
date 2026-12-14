use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagerConfig {
    pub fabric_id: u64,
    pub controller_id: u64,
    pub local_address: String,
}

pub(crate) fn config_path(base: &str) -> String {
    format!("{}/config.json", base)
}

pub(crate) fn pem_path(base: &str) -> String {
    format!("{}/pem", base)
}

pub(crate) fn devices_path(base: &str) -> String {
    format!("{}/devices.json", base)
}

pub(crate) fn load_config(base: &str) -> Result<ManagerConfig> {
    let path = config_path(base);
    let data = std::fs::read_to_string(&path).context(format!("reading config from {}", path))?;
    serde_json::from_str(&data).context("parsing config.json")
}

pub(crate) fn save_config(base: &str, config: &ManagerConfig) -> Result<()> {
    let path = config_path(base);
    let data = serde_json::to_string_pretty(config)?;
    crate::util::fileutil::write_atomically(&path, data.as_bytes())
        .with_context(|| format!("writing config to {}", path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn config_replaces_the_file_without_truncating_the_previous_version() {
        let dir = std::env::temp_dir().join(format!("matc-config-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let base = dir.to_str().unwrap();
        let path = dir.join("config.json");
        let mut config = ManagerConfig {
            fabric_id: 1,
            controller_id: 2,
            local_address: "[::1]:0".into(),
        };
        save_config(base, &config).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let previous = fs::File::open(&path).unwrap();
        config.controller_id = 3;
        save_config(base, &config).unwrap();

        let old: ManagerConfig = serde_json::from_reader(previous).unwrap();
        assert_eq!(old.controller_id, 2);
        assert_eq!(load_config(base).unwrap().controller_id, 3);
        assert_eq!(
            fs::read(path).unwrap(),
            serde_json::to_vec_pretty(&config).unwrap()
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
