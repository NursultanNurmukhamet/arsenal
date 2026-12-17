//! Общие для всех форматов кирпичики.

use std::collections::HashMap;

use arsenal_core::model::{ENV_PREFIX, EntryPatch, Kind, PREFIX, S_PRIVATE_KEY, attr_name, is_safe_ssh_word};
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use zeroize::Zeroizing;

use crate::{
    ImportItem, Parsed, Source,
    error::{Error, Result},
    keys,
};

pub const PASSWORD: &str = "Password";
pub const NOTES: &str = "Notes";
pub const VALUE: &str = "value";
pub const OTP: &str = "otp";
/// Предел числа записей в одном файле.
pub const MAX_ITEMS: usize = 200_000;

/// Поля, которыми управляет сам Arsenal.
const SERVICE: [&str; 3] = ["arsenal.type", "arsenal.favorite", "arsenal.color"];
const STANDARD: [&str; 5] = ["Title", "UserName", "Password", "URL", "Notes"];

pub fn item(kind: Kind) -> ImportItem {
    ImportItem {
        kind,
        patch: EntryPatch::default(),
        group: vec![],
        attachments: vec![],
        error: None,
        key_ref: None,
        jump_ref: None,
    }
}

pub fn error_item(kind: Kind, title: impl Into<String>, error: impl Into<String>) -> ImportItem {
    let mut i = item(kind);
    i.patch.title = Some(title.into());
    i.error = Some(error.into());
    i
}

pub fn parsed(source: Source, items: Vec<ImportItem>) -> Parsed {
    Parsed { source, items, columns: None, plaintext: false }
}

pub fn some(s: &str) -> Option<String> {
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_owned())
}

impl ImportItem {
    pub(crate) fn attr(&mut self, name: &str, value: &str) {
        let name = name.trim();
        if name.is_empty() || value.is_empty() || SERVICE.contains(&name) {
            return;
        }
        let name = name.strip_prefix(PREFIX).unwrap_or(name);
        let name = if STANDARD.contains(&name) || name.is_empty() { format!("{name}_") } else { name.to_owned() };
        self.patch.attrs.insert(name, value.to_owned());
    }

    /// Секрет с занятым именем получает номер: значения не теряются.
    pub(crate) fn secret(&mut self, name: &str, value: &str) {
        if value.is_empty() {
            return;
        }
        let name = match name.trim() {
            "" => "secret",
            n if SERVICE.contains(&n) || ["Title", "UserName", "URL"].contains(&n) => &format!("{n}_"),
            n => n,
        };
        let mut key = name.to_owned();
        let mut n = 2;
        while self.patch.secrets.get(&key).is_some_and(|v| v.as_str() != value) {
            key = format!("{name} {n}");
            n += 1;
        }
        self.patch.secrets.insert(key, Zeroizing::new(value.to_owned()));
    }

    pub(crate) fn title(&self) -> &str {
        self.patch.title.as_deref().unwrap_or("")
    }

    pub(crate) fn note(&mut self, line: &str) {
        let notes = self.patch.notes.get_or_insert_default();
        if !notes.is_empty() {
            notes.push('\n');
        }
        notes.push_str(line);
    }

    /// Текст заметки: у записи Note он секретный.
    pub(crate) fn set_notes(&mut self, text: &str) {
        if text.trim().is_empty() {
        } else if self.kind == Kind::Note {
            self.secret(NOTES, text);
        } else {
            self.patch.notes = Some(text.to_owned());
        }
    }

    /// Заполняет host, port и пользователя из адреса вида `ssh://user@host:port`.
    pub(crate) fn server_from(&mut self, addr: &Address) {
        self.kind = Kind::Server;
        self.attr("host", &addr.host);
        if let Some(p) = addr.port {
            self.attr("port", &p.to_string());
        }
        if self.patch.username.is_none() {
            self.patch.username = addr.user.clone();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
}

/// `[user@]host[:port]`, IPv6 с портом в квадратных скобках.
pub fn parse_address(s: &str) -> Option<Address> {
    let s = s.trim();
    let (user, rest) = match s.rsplit_once('@') {
        Some((u, r)) => (some(u), r),
        None => (None, s),
    };
    let (host, port) = if let Some(r) = rest.strip_prefix('[') {
        let (host, tail) = r.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) => Some(p.parse().ok()?),
            None if tail.is_empty() => None,
            None => return None,
        };
        (host, port)
    } else if rest.matches(':').count() == 1 {
        let (h, p) = rest.split_once(':')?;
        (h, Some(p.parse().ok()?))
    } else {
        (rest, None)
    };
    if host.is_empty() || port == Some(0) || !is_safe_ssh_word(host) || host.contains('@') {
        return None;
    }
    if user.as_deref().is_some_and(|u| !is_safe_ssh_word(u)) {
        return None;
    }
    Some(Address { user, host: host.to_owned(), port })
}

/// Адрес из ссылок `ssh://` и `sftp://`.
pub fn ssh_url(url: &str) -> Option<Address> {
    let (scheme, rest) = url.trim().split_once("://")?;
    if !scheme.eq_ignore_ascii_case("ssh") && !scheme.eq_ignore_ascii_case("sftp") {
        return None;
    }
    let mut addr = parse_address(rest.split(['/', '?', '#']).next()?)?;
    // В ссылке может стоять user:password, пароль из неё не берём.
    if let Some(u) = &addr.user {
        addr.user = u.split(':').next().and_then(some);
    }
    Some(addr)
}

pub fn url_host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    rest.split(['/', '?', '#']).next().unwrap_or(rest)
}

/// UTF-8 с BOM и без, UTF-16 с BOM.
pub fn text(bytes: &[u8]) -> Result<Zeroizing<String>> {
    let bad = || Error::Format("кодировка не UTF-8".into());
    let wide = |f: fn([u8; 2]) -> u16, b: &[u8]| {
        let units: Zeroizing<Vec<u16>> = Zeroizing::new(b.as_chunks::<2>().0.iter().map(|c| f(*c)).collect());
        String::from_utf16(&units).map(Zeroizing::new).map_err(|_| bad())
    };
    match bytes {
        [0xEF, 0xBB, 0xBF, r @ ..] => std::str::from_utf8(r).map(|s| Zeroizing::new(s.to_owned())).map_err(|_| bad()),
        [0xFF, 0xFE, r @ ..] => wide(u16::from_le_bytes, r),
        [0xFE, 0xFF, r @ ..] => wide(u16::from_be_bytes, r),
        _ => std::str::from_utf8(bytes).map(|s| Zeroizing::new(s.to_owned())).map_err(|_| bad()),
    }
}

/// Даты из чужих файлов: RFC 3339, дата, секунды Unix.
pub fn date(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if let Ok(d) = DateTime::parse_from_rfc3339(s) {
        return Some(d.with_timezone(&Utc));
    }
    for f in ["%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(d) = NaiveDateTime::parse_from_str(s, f) {
            return Some(d.and_utc());
        }
    }
    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        return d.and_hms_opt(0, 0, 0).map(|d| d.and_utc());
    }
    s.parse().ok().and_then(|t| DateTime::from_timestamp(t, 0))
}

pub fn tags(s: &str, separators: &[char]) -> Option<Vec<String>> {
    let v: Vec<String> = s.split(separators).filter_map(some).collect();
    (!v.is_empty()).then_some(v)
}

/// Путь групп из строки с разделителем.
pub fn path(s: &str, sep: char) -> Vec<String> {
    s.split(sep).filter_map(some).collect()
}

pub fn truthy(s: &str) -> bool {
    matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "y" | "да")
}

/// Поле записи любого менеджера паролей.
pub struct RawField {
    pub name: String,
    pub value: Zeroizing<String>,
    pub protected: bool,
}

/// Запись KeePass до превращения в элементы импорта.
#[derive(Default)]
pub struct RawEntry {
    pub id: String,
    pub group: Vec<String>,
    pub fields: Vec<RawField>,
    pub tags: Vec<String>,
    pub expires: Option<DateTime<Utc>>,
    pub attachments: Vec<(String, Zeroizing<Vec<u8>>)>,
    /// Имена вложений, содержимого которых в файле нет.
    pub missing: Vec<String>,
    pub error: Option<String>,
}

/// Собирает элементы из записей KeePass: типы Arsenal, ssh-адреса, ключи из вложений, ссылки между записями.
pub fn from_keepass(entries: Vec<RawEntry>) -> Result<Vec<ImportItem>> {
    if entries.len() > MAX_ITEMS {
        return Err(Error::TooLarge("слишком много записей".into()));
    }
    let mut out = Linker::default();
    for e in entries {
        let get = |n: &str| e.fields.iter().find(|f| f.name == n).map(|f| f.value.as_str());
        let own = get("arsenal.type").and_then(Kind::parse);
        let mut i = item(own.unwrap_or(Kind::Password));
        i.group = e.group.clone();
        i.error = e.error;
        i.patch.favorite = (get("arsenal.favorite") == Some("1")).then_some(true);
        i.patch.color = get("arsenal.color").and_then(some);
        i.patch.expires = e.expires.map(Some);
        let tags: Vec<String> = e.tags.iter().filter_map(|t| some(t)).collect();
        i.patch.tags = (!tags.is_empty()).then_some(tags);
        for f in &e.fields {
            let v = f.value.as_str();
            match f.name.as_str() {
                "Title" => i.patch.title = some(v),
                "UserName" => i.patch.username = some(v),
                "URL" => i.patch.url = some(v),
                "Notes" if !f.protected && i.kind != Kind::Note => {
                    i.patch.notes = (!v.is_empty()).then(|| v.to_owned());
                }
                n if f.protected || n == PASSWORD || n == NOTES => i.secret(n, v),
                n => i.attr(n, v),
            }
        }
        for m in &e.missing {
            i.note(&format!("Вложения нет в файле импорта: {m}"));
        }
        i.attachments = e.attachments;
        if own.is_none() {
            if let Some(a) = i.patch.url.as_deref().and_then(ssh_url) {
                i.server_from(&a);
            }
            let extra = keys_from_attachments(&mut i);
            let first = out.items.len() + 1;
            if i.kind == Kind::Server && !extra.is_empty() {
                i.key_ref = Some(first);
            }
            out.push(Some(e.id), i);
            for k in extra {
                out.push(None, k);
            }
        } else {
            out.push(Some(e.id), i);
        }
    }
    Ok(out.finish())
}

const KEEAGENT: &str = "KeeAgent.settings";

/// Ключи KeeAgent и KeePassXC лежат во вложениях. Запись, созданная ради ключа, сама становится ssh_key.
fn keys_from_attachments(i: &mut ImportItem) -> Vec<ImportItem> {
    let is_key = |a: &(String, Zeroizing<Vec<u8>>)| keys::looks_like_key(&a.1);
    let count = i.attachments.iter().filter(|a| is_key(a)).count();
    if count == 0 {
        return vec![];
    }
    let all = std::mem::take(&mut i.attachments);
    let (found, rest): (Vec<_>, Vec<_>) = all.into_iter().partition(is_key);
    i.attachments = rest;
    i.attachments.retain(|(n, _)| n != KEEAGENT);
    let password = i.patch.secrets.get(PASSWORD).cloned();
    let phrase = password.as_ref().map(|p| p.as_str());
    let parsed: Vec<_> = found
        .into_iter()
        .filter_map(|(name, data)| {
            let t = std::str::from_utf8(&data).ok()?;
            Some((name, keys::import(t, phrase)))
        })
        .collect();
    if let [(_, key)] = parsed.as_slice()
        && i.kind == Kind::Password
        && (phrase.is_none() || key.encrypted)
    {
        i.kind = Kind::SshKey;
        key.fill(i);
        return vec![];
    }
    parsed
        .into_iter()
        .map(|(name, key)| {
            let mut k = item(Kind::SshKey);
            k.group = i.group.clone();
            k.patch.title = Some(format!("{} ({name})", i.title()));
            key.fill(&mut k);
            k
        })
        .collect()
}

/// Восстанавливает ссылки `key` и `jump`, записанные идентификаторами исходного файла.
#[derive(Default)]
pub struct Linker {
    pub items: Vec<ImportItem>,
    ids: HashMap<String, usize>,
}

impl Linker {
    pub fn push(&mut self, id: Option<String>, i: ImportItem) {
        if let Some(id) = id.filter(|s| !s.is_empty()) {
            self.ids.insert(id.to_lowercase(), self.items.len());
        }
        self.items.push(i);
    }

    pub fn finish(mut self) -> Vec<ImportItem> {
        for n in 0..self.items.len() {
            if self.items[n].kind != Kind::Server {
                continue;
            }
            let mut find = |name: &str| {
                let id = self.items[n].patch.attrs.remove(name)?;
                self.ids.get(&id.to_lowercase()).copied()
            };
            let (key, jump) = (find("key"), find("jump"));
            if let Some(k) = key.filter(|k| self.items[*k].kind == Kind::SshKey) {
                self.items[n].key_ref = Some(k);
            }
            self.items[n].jump_ref = jump.filter(|j| self.items[*j].kind == Kind::Server);
        }
        self.items
    }
}

/// Проверки, одинаковые для всех форматов.
pub fn finish(p: &mut Parsed) {
    let trusted = matches!(p.source, Source::Kdbx) || (p.source == Source::Json && p.columns.is_none());
    for i in &mut p.items {
        // Права агентов ИИ и состояние ротации задаёт только владелец, а не чужой файл.
        // Поле с обычным именем важнее такого же с повторённой приставкой.
        let (plain, odd): (Vec<_>, Vec<_>) =
            std::mem::take(&mut i.patch.attrs).into_iter().partition(|(name, _)| attr_name(name) == name);
        for (name, value) in plain.into_iter().chain(odd) {
            let n = attr_name(&name);
            if !(n.is_empty() || n == "ai" || n.starts_with("ai_") || n == "previous_key") {
                let n = if STANDARD.contains(&n) { format!("{n}_") } else { n.to_owned() };
                i.patch.attrs.entry(n).or_insert(value);
            }
        }
        for (name, value) in std::mem::take(&mut i.patch.secrets) {
            let n = if name.starts_with(PREFIX) { format!("{}_", attr_name(&name)) } else { name };
            i.patch.secrets.entry(n).or_insert(value);
        }
        if !trusted && let Some(c) = i.patch.attrs.remove("command") {
            i.patch.attrs.insert("imported_command".into(), c);
        }
        if i.title().is_empty() {
            let a = &i.patch.attrs;
            let t = a.get("host").cloned().or_else(|| i.patch.url.as_deref().map(|u| url_host(u).to_owned()));
            i.patch.title = t.filter(|t| !t.is_empty()).or_else(|| i.patch.username.clone()).or(Some("Без названия".into()));
        }
        if i.kind == Kind::Server && i.error.is_none() {
            i.error = server_error(i);
        }
    }
    break_cycles(&mut p.items);
}

fn server_error(i: &ImportItem) -> Option<String> {
    let host = i.patch.attrs.get("host").map_or("", String::as_str);
    if !is_safe_ssh_word(host) {
        return Some("недопустимое имя хоста".into());
    }
    if !is_safe_ssh_word(i.patch.username.as_deref().unwrap_or("")) {
        return Some("недопустимое имя пользователя".into());
    }
    if i.patch.attrs.get("port").is_some_and(|p| !p.parse::<u16>().is_ok_and(|p| p > 0)) {
        return Some("порт должен быть от 1 до 65535".into());
    }
    None
}

/// Цепочка jump-хостов не должна замыкаться.
fn break_cycles(items: &mut [ImportItem]) {
    // 0 — не проверен, иначе номер обхода, в котором встретился.
    let mut seen = vec![0usize; items.len()];
    for start in 0..items.len() {
        let mut at = start;
        while seen[at] == 0 {
            seen[at] = start + 1;
            match items[at].jump_ref {
                Some(next) if next >= items.len() || seen[next] == start + 1 => {
                    items[at].jump_ref = None;
                    break;
                }
                Some(next) => at = next,
                None => break,
            }
        }
    }
}

/// В файле есть открытые секреты. Зашифрованный ключ открытым секретом не считается.
pub fn has_plain_secrets(items: &[ImportItem]) -> bool {
    items.iter().flat_map(|i| &i.patch.secrets).any(|(n, v)| n != S_PRIVATE_KEY || !keys::is_encrypted(v))
        || items.iter().any(|i| !i.attachments.is_empty())
}

pub fn is_env_name(name: &str) -> bool {
    let name = name.strip_prefix(ENV_PREFIX).unwrap_or(name);
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}
