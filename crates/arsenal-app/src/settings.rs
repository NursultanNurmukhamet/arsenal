//! Настройки интерфейса: открытый файл без секретов.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use arsenal_core::vault::write_file_atomic;
use serde::{Deserialize, Serialize};

use crate::error::{ApiError, Result};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Settings {
    pub language: String,
    pub theme: String,
    pub zoom: u32,
    pub animations: bool,
    pub lock_minutes: u32,
    pub lock_on_minimize: bool,
    pub lock_on_os_lock: bool,
    pub lock_on_network_loss: bool,
    pub clipboard_seconds: u32,
    pub reveal_seconds: u32,
    pub key_minutes: u32,
    pub terminal: String,
    pub backup_folder: Option<String>,
    pub backup_hours: u32,
    pub backup_keep: u32,
    pub mcp_enabled: bool,
    pub mcp_port: u16,
    pub autostart: bool,
    pub start_hidden: bool,
    pub block_screenshots: bool,
    pub quick_unlock: bool,
    pub confirm_key_use: bool,
    /// Доступ программ этого пользователя через `arsenal` и Ansible: `ask` (секреты после подтверждения
    /// в приложении), `allow` (без вопросов) или `off`.
    pub cli_access: String,
    pub hotkeys: BTreeMap<String, String>,
    pub card_size: String,
    pub view: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            language: "ru".into(),
            theme: "dark".into(),
            zoom: 100,
            animations: true,
            lock_minutes: 30,
            lock_on_minimize: false,
            lock_on_os_lock: true,
            lock_on_network_loss: false,
            clipboard_seconds: 15,
            reveal_seconds: 10,
            key_minutes: 60,
            terminal: "auto".into(),
            backup_folder: None,
            backup_hours: 24,
            backup_keep: 10,
            mcp_enabled: false,
            mcp_port: 47821,
            autostart: false,
            start_hidden: false,
            block_screenshots: false,
            quick_unlock: false,
            confirm_key_use: true,
            cli_access: "ask".into(),
            hotkeys: BTreeMap::new(),
            card_size: "m".into(),
            view: "grid".into(),
        }
    }
}

impl Settings {
    fn check(&self) -> Result<()> {
        let one_of = |v: &str, all: &[&str]| all.contains(&v);
        let ok = one_of(&self.language, &["ru", "en"])
            && one_of(&self.theme, &["dark", "light", "system"])
            && one_of(&self.card_size, &["s", "m", "l"])
            && one_of(&self.cli_access, &["ask", "allow", "off"])
            && one_of(&self.view, &["grid", "list", "compact"])
            && (80..=150).contains(&self.zoom)
            && (1..=1440).contains(&self.lock_minutes)
            && (5..=300).contains(&self.clipboard_seconds)
            && (3..=120).contains(&self.reveal_seconds)
            && (1..=43200).contains(&self.key_minutes)
            && (1..=8760).contains(&self.backup_hours)
            && (1..=1000).contains(&self.backup_keep)
            && self.mcp_port >= 1024;
        ok.then_some(()).ok_or_else(|| ApiError::invalid("недопустимое значение настройки"))
    }
}

/// Название учётки и организация для показа в списке выбора (необязательные, задаёт пользователь).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Account {
    pub name: Option<String>,
    pub org: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Local {
    pub settings: Settings,
    pub recent: Vec<String>,
    pub accounts: BTreeMap<String, Account>,
}

pub struct Store {
    path: PathBuf,
    pub local: Local,
}

impl Store {
    pub fn load(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir)?;
        let path = dir.join("settings.json");
        let local = match fs::read(&path) {
            // Испорченные настройки не должны мешать открыть хранилище.
            Ok(b) => serde_json::from_slice::<Local>(&b).ok().filter(|l| l.settings.check().is_ok()).unwrap_or_default(),
            Err(_) => Local::default(),
        };
        Ok(Self { path, local })
    }

    fn save(&self) -> Result<()> {
        Ok(write_file_atomic(&self.path, &serde_json::to_vec_pretty(&self.local)?)?)
    }

    pub fn update(&mut self, patch: serde_json::Value) -> Result<()> {
        let mut value = serde_json::to_value(&self.local.settings)?;
        let (Some(target), Some(patch)) = (value.as_object_mut(), patch.as_object()) else {
            return Err(ApiError::invalid("ожидался объект настроек"));
        };
        for (k, v) in patch {
            if !target.contains_key(k) {
                return Err(ApiError::invalid(format!("неизвестная настройка: {k}")));
            }
            target.insert(k.clone(), v.clone());
        }
        let new: Settings = serde_json::from_value(value)?;
        new.check()?;
        self.local.settings = new;
        self.save()
    }

    pub fn remember(&mut self, path: &str) -> Result<()> {
        self.local.recent.retain(|p| p != path);
        self.local.recent.insert(0, path.to_owned());
        self.local.recent.truncate(10);
        self.save()
    }

    pub fn forget(&mut self, path: &str) -> Result<()> {
        self.local.recent.retain(|p| p != path);
        self.local.accounts.remove(path);
        self.save()
    }

    /// Название и организация учётки. Пустые значения стирают подпись; слишком длинные отклоняются.
    pub fn set_account(&mut self, path: &str, name: Option<&str>, org: Option<&str>) -> Result<()> {
        let clean = |v: Option<&str>| -> Result<Option<String>> {
            let v = v.map(str::trim).filter(|s| !s.is_empty());
            if v.is_some_and(|s| s.chars().count() > 80) {
                return Err(ApiError::invalid("название не длиннее 80 символов"));
            }
            Ok(v.map(str::to_owned))
        };
        let account = Account { name: clean(name)?, org: clean(org)? };
        if account == Account::default() {
            self.local.accounts.remove(path);
        } else {
            self.local.accounts.insert(path.to_owned(), account);
        }
        self.save()
    }
}

/// Папка данных по правилам системы (5.2). Папка `arsenal-data` рядом с программой включает портативный режим.
pub fn data_dir() -> Result<PathBuf> {
    if let Some(d) = std::env::var_os("ARSENAL_DATA_DIR").filter(|d| !d.is_empty()) {
        return Ok(d.into());
    }
    let portable = std::env::current_exe().ok().and_then(|p| Some(p.parent()?.join("arsenal-data")));
    if let Some(p) = portable.filter(|p| !cfg!(target_os = "macos") && p.is_dir()) {
        return Ok(p);
    }
    let var = |n: &str| std::env::var_os(n).filter(|v| !v.is_empty()).map(PathBuf::from);
    let dir = if cfg!(windows) {
        var("APPDATA").map(|d| d.join("Arsenal"))
    } else if cfg!(target_os = "macos") {
        var("HOME").map(|d| d.join("Library/Application Support/Arsenal"))
    } else {
        var("XDG_DATA_HOME").or_else(|| var("HOME").map(|h| h.join(".local/share"))).map(|d| d.join("arsenal"))
    };
    dir.ok_or_else(|| ApiError::internal("не найдена домашняя папка пользователя"))
}
