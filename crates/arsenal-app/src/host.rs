//! То, что ядру нужно от системы и окна. Настоящая реализация в arsenal-platform и оболочке, в тестах подделка.

use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::Value;

use crate::error::{ApiError, Result};

#[derive(Debug, Clone, Serialize)]
pub struct Terminal {
    pub id: String,
    pub name: String,
}

pub trait Host: Send + Sync {
    /// Событие для интерфейса.
    fn emit(&self, event: Value);
    fn notify(&self, _title: &str, _body: &str) {}
    /// Просит показать окно поверх остальных, не забирая фокус (запрос подтверждения).
    fn attention(&self) {}
    /// Показывает окно и передаёт ему фокус (быстрый поиск).
    fn show(&self) {}
    /// Кладёт секрет в буфер, исключая его из истории, и очищает через `seconds`, если содержимое не изменилось.
    fn copy_secret(&self, text: &str, seconds: u32) -> Result<()>;
    /// Очищает буфер обмена, если в нём всё ещё секрет, скопированный приложением.
    fn clear_clipboard(&self) {}
    fn terminals(&self) -> Vec<Terminal>;
    fn open_terminal(&self, terminal: &str, program: &Path, args: &[String], env: &[(String, String)]) -> Result<()>;

    /// Причина, по которой быстрая разблокировка недоступна.
    fn quick_unlock_problem(&self) -> Option<String> {
        Some("не поддерживается".into())
    }
    fn quick_store(&self, _vault: &Path, _secret: &[u8]) -> Result<()> {
        Err(ApiError::new("unsupported", "быстрая разблокировка недоступна"))
    }
    /// Показывает системный запрос биометрии или PIN.
    fn quick_load(&self, _vault: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        Err(ApiError::new("unsupported", "быстрая разблокировка недоступна"))
    }
    fn quick_exists(&self, _vault: &Path) -> bool {
        false
    }
    fn quick_delete(&self, _vault: &Path) {}

    /// Программа, которая отвечает на запрос пароля ssh (см. askpass).
    fn askpass(&self) -> Option<PathBuf> {
        std::env::current_exe().ok()
    }
    fn home(&self) -> Result<PathBuf> {
        let name = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
        std::env::var_os(name).map(PathBuf::from).ok_or_else(|| ApiError::internal("не найдена домашняя папка"))
    }
    fn settings_changed(&self, _settings: &crate::settings::Settings) -> Result<()> {
        Ok(())
    }
}
