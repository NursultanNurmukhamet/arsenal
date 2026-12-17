use serde::Serialize;

/// Ошибка для интерфейса и CLI. Текст готов к показу и не содержит секретов.
#[derive(Debug, Clone, Serialize, thiserror::Error)]
#[error("{message}")]
pub struct ApiError {
    pub code: &'static str,
    pub message: String,
}

pub type Result<T> = std::result::Result<T, ApiError>;

impl ApiError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
    pub fn invalid(m: impl Into<String>) -> Self {
        Self::new("invalid", m)
    }
    pub fn denied(m: impl Into<String>) -> Self {
        Self::new("denied", m)
    }
    pub fn not_found() -> Self {
        Self::new("not_found", "запись не найдена")
    }
    pub fn locked() -> Self {
        Self::new("locked", "хранилище заблокировано")
    }
    pub fn internal(m: impl std::fmt::Display) -> Self {
        Self::new("internal", m.to_string())
    }
}

impl From<arsenal_core::Error> for ApiError {
    fn from(e: arsenal_core::Error) -> Self {
        use arsenal_core::Error as E;
        let code = match &e {
            E::WrongKey => "wrong_key",
            E::Locked => "in_use",
            E::ChangedOnDisk => "changed_on_disk",
            E::NotFound => "not_found",
            E::EmptyPassword | E::AlreadyExists(_) | E::Invalid(_) | E::Ssh(_) => "invalid",
            E::Format(_) => "unsupported",
            E::Verify(_) => "internal",
            E::Io(_) => "io",
        };
        Self::new(code, e.to_string())
    }
}

impl From<std::io::Error> for ApiError {
    fn from(e: std::io::Error) -> Self {
        Self::new("io", format!("ошибка файла: {e}"))
    }
}

impl From<serde_json::Error> for ApiError {
    /// Подробности serde могут содержать кусок значения, поэтому наружу не передаются.
    fn from(e: serde_json::Error) -> Self {
        Self::invalid(format!("неверные параметры (позиция {}:{})", e.line(), e.column()))
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        Self::new("io", format!("ошибка журнала: {e}"))
    }
}
