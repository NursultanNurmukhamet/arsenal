use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

/// Ошибки импорта и экспорта. Тексты готовы к показу и не содержат значений из файла.
#[derive(Debug, Error)]
pub enum Error {
    #[error("не удалось определить формат файла")]
    UnknownFormat,
    #[error("файл повреждён или имеет другой формат: {0}")]
    Format(String),
    #[error("файл слишком большой: {0}")]
    TooLarge(String),
    #[error("файл зашифрован, введите пароль")]
    PasswordRequired,
    #[error("неверный пароль или файл повреждён")]
    WrongPassword,
    #[error("не поддерживается: {0}")]
    Unsupported(String),
    #[error("некорректные данные: {0}")]
    Invalid(String),
    #[error(transparent)]
    Core(#[from] arsenal_core::error::Error),
    #[error("ошибка файла: {0}")]
    Io(#[from] std::io::Error),
}

pub(crate) fn format(text: &str) -> Error {
    Error::Format(text.to_owned())
}
