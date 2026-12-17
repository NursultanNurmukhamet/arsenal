use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

/// Ошибки ядра. Тексты не содержат значений секретов.
#[derive(Debug, Error)]
pub enum Error {
    #[error("неверный мастер-пароль или ключевой файл")]
    WrongKey,
    #[error("мастер-пароль не может быть пустым")]
    EmptyPassword,
    #[error("хранилище уже открыто другим экземпляром Arsenal")]
    Locked,
    #[error("файл хранилища изменён другой программой; откройте его заново")]
    ChangedOnDisk,
    #[error("файл уже существует: {0}")]
    AlreadyExists(String),
    #[error("хранилище повреждено или имеет неподдерживаемый формат: {0}")]
    Format(String),
    #[error("запись хранилища не прошла проверку, файл на диске не изменён: {0}")]
    Verify(String),
    #[error("запись не найдена")]
    NotFound,
    #[error("некорректные данные: {0}")]
    Invalid(String),
    #[error("ошибка SSH-ключа: {0}")]
    Ssh(String),
    #[error("ошибка файла: {0}")]
    Io(#[from] std::io::Error),
}
