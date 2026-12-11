//! Per-device binding keys, stored locally.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Binding {
    pub serial: String,
    pub account_hex: String,
    pub key_hex: String,
    #[serde(default)]
    pub mac: Option<String>,
    #[serde(default)]
    pub bound_at: String,
}

impl Binding {
    pub fn account(&self) -> [u8; 40] {
        let bytes = hex::decode(&self.account_hex).unwrap_or_default();
        let mut out = [0u8; 40];
        let n = bytes.len().min(40);
        out[..n].copy_from_slice(&bytes[..n]);
        out
    }

    pub fn key(&self) -> [u8; 32] {
        let bytes = hex::decode(&self.key_hex).unwrap_or_default();
        let mut out = [0u8; 32];
        let n = bytes.len().min(32);
        out[..n].copy_from_slice(&bytes[..n]);
        out
    }
}

#[derive(Serialize, Deserialize, Default)]
pub struct Store {
    #[serde(default)]
    pub devices: Vec<Binding>,
}

impl Store {
    pub fn path() -> PathBuf {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join(".config/mike-local/bindings.json")
    }

    pub fn load() -> anyhow::Result<Self> {
        let path = Self::path();
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(&path)?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn save(&self) -> anyhow::Result<()> {
        let path = Self::path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
        }
        std::fs::write(&path, serde_json::to_string_pretty(self)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    pub fn get(&self, serial: &str) -> Option<&Binding> {
        self.devices.iter().find(|b| b.serial == serial)
    }

    pub fn put(&mut self, binding: Binding) {
        self.devices.retain(|b| b.serial != binding.serial);
        self.devices.push(binding);
    }

    pub fn remove(&mut self, serial: &str) -> bool {
        let before = self.devices.len();
        self.devices.retain(|b| b.serial != serial);
        self.devices.len() != before
    }
}
