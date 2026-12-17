//! Тонкий слой различий между системами: буфер обмена, терминалы, быстрая разблокировка, блокировка экрана.

pub mod clipboard;
pub mod quick;
pub mod session;
pub mod terminal;

pub type Result<T> = std::result::Result<T, String>;

pub(crate) fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}
