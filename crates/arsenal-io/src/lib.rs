//! Импорт и экспорт Arsenal.
//!
//! Чистые функции над байтами: диалоги и запись в хранилище делает вызывающая сторона.
//!
//! Правила для вызывающей стороны:
//! - `ImportItem::key_ref` и `jump_ref` указывают на элементы того же `Parsed::items`; после добавления записей
//!   в поля `key` и `jump` сервера нужно записать их новые идентификаторы;
//! - уровень подтверждения `ai` никогда не импортируется, а `command` из недоверенных форматов попадает
//!   в поле `imported_command`, чтобы чужой файл не мог подставить запускаемую команду;
//! - CSV с `=`, `+`, `-`, `@` в начале ячейки экспортируется с апострофом, а имена изменённых столбцов
//!   перечислены в столбце `escaped` той же строки, поэтому обратный импорт восстанавливает значения точно.

mod ansible;
mod arsenal_json;
mod bitwarden;
mod common;
mod crypto;
mod csv_import;
mod detect;
mod dotenv;
mod duplicates;
mod error;
mod export;
mod generic;
mod gitlab;
mod keepass;
mod keepass_xml;
mod keys;
mod known_hosts;
mod onepassword;
mod ppk;
mod putty;
mod ssh_config;
mod yaml;

use std::{collections::BTreeMap, path::Path};

use arsenal_core::model::{EntryPatch, Kind};
use zeroize::Zeroizing;

pub use detect::detect;
pub use duplicates::{DuplicateIndex, vault_fingerprints};
pub use error::{Error, Result};
pub use export::{Format, export};
pub use generic::{FIELDS, guess_mapping};
pub use keys::parse_key;
#[cfg(windows)]
pub use putty::read_putty_sessions;
pub use putty::{PuttySession, parse_putty_sessions};
pub use ssh_config::{parse_ssh_dir, ssh_alias};

/// Предел размера двоичных и зашифрованных контейнеров.
pub const MAX_CONTAINER: usize = 256 * 1024 * 1024;
/// Предел размера текстовых форматов.
pub const MAX_TEXT: usize = 64 * 1024 * 1024;

/// Одна строка предпросмотра. `Debug` намеренно не реализован: внутри секреты.
pub struct ImportItem {
    pub kind: Kind,
    pub patch: EntryPatch,
    /// Путь групп ниже корня.
    pub group: Vec<String>,
    pub attachments: Vec<(String, Zeroizing<Vec<u8>>)>,
    /// Строка с ошибкой остаётся в предпросмотре и не мешает остальным.
    pub error: Option<String>,
    /// Индекс элемента ssh_key, которым пользуется сервер.
    pub key_ref: Option<usize>,
    /// Индекс сервера, через который идёт подключение.
    pub jump_ref: Option<usize>,
}

pub struct Parsed {
    pub source: Source,
    pub items: Vec<ImportItem>,
    /// Столбцы для сопоставления, только у `csv` и `json`.
    pub columns: Option<Vec<String>>,
    /// Исходный файл содержит открытые секреты.
    pub plaintext: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    Kdbx,
    KeepassXml,
    KeepassCsv,
    BitwardenJson,
    BitwardenCsv,
    Onepassword1pux,
    OnepasswordCsv,
    LastpassCsv,
    BrowserCsv,
    SshDir,
    KnownHosts,
    Ansible,
    Putty,
    Dotenv,
    /// Ответ API GitLab со списком переменных CI/CD.
    Gitlab,
    Csv,
    Json,
    Auto,
}

impl Source {
    pub const ALL: [Source; 18] = [
        Source::Kdbx,
        Source::KeepassXml,
        Source::KeepassCsv,
        Source::BitwardenJson,
        Source::BitwardenCsv,
        Source::Onepassword1pux,
        Source::OnepasswordCsv,
        Source::LastpassCsv,
        Source::BrowserCsv,
        Source::SshDir,
        Source::KnownHosts,
        Source::Ansible,
        Source::Putty,
        Source::Dotenv,
        Source::Gitlab,
        Source::Csv,
        Source::Json,
        Source::Auto,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Source::Kdbx => "kdbx",
            Source::KeepassXml => "keepass_xml",
            Source::KeepassCsv => "keepass_csv",
            Source::BitwardenJson => "bitwarden_json",
            Source::BitwardenCsv => "bitwarden_csv",
            Source::Onepassword1pux => "onepassword_1pux",
            Source::OnepasswordCsv => "onepassword_csv",
            Source::LastpassCsv => "lastpass_csv",
            Source::BrowserCsv => "browser_csv",
            Source::SshDir => "ssh_dir",
            Source::KnownHosts => "known_hosts",
            Source::Ansible => "ansible",
            Source::Putty => "putty",
            Source::Dotenv => "dotenv",
            Source::Gitlab => "gitlab",
            Source::Csv => "csv",
            Source::Json => "json",
            Source::Auto => "auto",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

pub struct Input<'a> {
    pub bytes: &'a [u8],
    pub file_name: &'a str,
    /// Пароль контейнера или парольная фраза ключа.
    pub password: Option<&'a str>,
    /// Столбец файла -> поле Arsenal (см. [`FIELDS`]). Только для `csv` и `json`.
    pub mapping: Option<&'a BTreeMap<String, String>>,
}

/// Разбирает файл. `Source::Auto` определяет формат по содержимому и имени.
///
/// `Source::SshDir` принимает здесь один файл (ключ или config без Include); папку читает [`parse_ssh_dir`].
pub fn parse(source: Source, input: &Input) -> Result<Parsed> {
    let source = match source {
        Source::Auto => detect(input).ok_or(Error::UnknownFormat)?,
        s => s,
    };
    let limit = match source {
        Source::Kdbx | Source::Onepassword1pux | Source::Json | Source::BitwardenJson => MAX_CONTAINER,
        _ => MAX_TEXT,
    };
    if input.bytes.len() > limit {
        return Err(Error::TooLarge(format!("предел {} МБ", limit / 1024 / 1024)));
    }
    let mut parsed = match source {
        Source::Kdbx => keepass::parse(input),
        Source::KeepassXml => keepass_xml::parse(input),
        Source::KeepassCsv => csv_import::keepass(input),
        Source::BitwardenJson => bitwarden::parse(input),
        Source::BitwardenCsv => csv_import::bitwarden(input),
        Source::Onepassword1pux => onepassword::parse(input),
        Source::OnepasswordCsv => csv_import::onepassword(input),
        Source::LastpassCsv => csv_import::lastpass(input),
        Source::BrowserCsv => csv_import::browser(input),
        Source::SshDir => ssh_config::parse_file(input),
        Source::KnownHosts => known_hosts::parse(input),
        Source::Ansible => ansible::parse(input),
        Source::Putty => putty::parse(input),
        Source::Dotenv => dotenv::parse(input),
        Source::Gitlab => gitlab::parse(input),
        Source::Csv => generic::parse_csv(input),
        Source::Json => generic::parse_json(input),
        Source::Auto => Err(Error::UnknownFormat),
    }?;
    common::finish(&mut parsed);
    Ok(parsed)
}

/// Имя файла без пути.
pub(crate) fn base_name(name: &str) -> &str {
    Path::new(name).file_name().and_then(|n| n.to_str()).unwrap_or(name)
}
