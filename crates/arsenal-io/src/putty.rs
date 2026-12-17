//! PuTTY: ключи .ppk, сохранённые сессии, выгрузка реестра .reg.

use std::collections::{BTreeMap, HashMap};

use arsenal_core::model::Kind;
use zeroize::Zeroizing;

use crate::{
    Input, Parsed, Source,
    common::{self, MAX_ITEMS, finish, has_plain_secrets, item, parsed},
    error::{Error, Result, format},
    keys,
    ssh_config::{key_file, link_jump},
};

const SESSIONS: &str = r"Software\SimonTatham\PuTTY\Sessions";

/// Сохранённая сессия. Пароли PuTTY не хранит.
#[derive(Clone, Default)]
pub struct PuttySession {
    pub name: String,
    /// Может содержать пользователя: `user@host`.
    pub host: String,
    /// 0 — порт по умолчанию.
    pub port: u16,
    pub user: String,
    pub protocol: String,
    /// Путь к файлу .ppk.
    pub key_file: String,
    /// Содержимое файла .ppk, если его удалось прочитать.
    pub key: Option<Zeroizing<String>>,
    /// Промежуточный SSH-сервер (`user@host:port`), если прокси настроен как SSH.
    pub jump: String,
}

/// Серверы идут первыми, за ними ключи. Зашифрованный ключ остаётся строкой с ошибкой:
/// пользователь импортирует файл .ppk отдельно с парольной фразой.
pub fn parse_putty_sessions(sessions: &[PuttySession]) -> Parsed {
    let mut items = vec![];
    let mut by_alias: HashMap<String, usize> = HashMap::new();
    let mut key_items = vec![];
    let mut by_key: HashMap<&str, usize> = HashMap::new();
    let mut links = vec![];
    let sessions: Vec<&PuttySession> = sessions.iter().filter(|s| !s.host.trim().is_empty()).take(MAX_ITEMS).collect();
    for (n, s) in sessions.iter().enumerate() {
        let mut i = item(Kind::Server);
        i.patch.title = common::some(&s.name);
        let host = s.host.trim();
        let (user, host) = host.rsplit_once('@').unwrap_or(("", host));
        i.patch.username = common::some(user).or_else(|| common::some(&s.user));
        i.attr("host", host);
        if !matches!(s.port, 0 | 22) {
            i.attr("port", &s.port.to_string());
        }
        if !s.protocol.is_empty() && !s.protocol.eq_ignore_ascii_case("ssh") {
            i.error = Some("сессия не использует SSH".into());
        }
        if let Some(text) = &s.key {
            let k = *by_key.entry(&s.key_file).or_insert_with(|| {
                let mut k = item(Kind::SshKey);
                let name = s.key_file.rsplit(['\\', '/']).next().unwrap_or("");
                k.patch.title = common::some(name.strip_suffix(".ppk").unwrap_or(name));
                keys::import(text, None).fill(&mut k);
                key_items.push(k);
                key_items.len() - 1
            });
            links.push((n, k));
        } else if !s.key_file.is_empty() {
            i.note(&format!("Ключ: {}", s.key_file));
        }
        by_alias.entry(s.name.to_lowercase()).or_insert(n);
        by_alias.entry(host.to_lowercase()).or_insert(n);
        items.push(i);
    }
    for (n, s) in sessions.iter().enumerate().filter(|(_, s)| !s.jump.is_empty()) {
        if !link_jump(n, &s.jump, &mut items, &mut by_alias) {
            items[n].error = Some("недопустимый адрес промежуточного сервера".into());
        }
    }
    let base = items.len();
    for (n, k) in links {
        items[n].key_ref = Some(base + k);
    }
    items.append(&mut key_items);
    let plaintext = has_plain_secrets(&items);
    let mut p = Parsed { plaintext, ..parsed(Source::Putty, items) };
    finish(&mut p);
    p
}

/// Файл .ppk или выгрузка `reg export` ветки PuTTY.
pub fn parse(input: &Input) -> Result<Parsed> {
    let text = common::text(input.bytes)?;
    if is_reg(&text) {
        return Ok(parse_putty_sessions(&reg_sessions(&text)?));
    }
    if !text.trim_start().starts_with("PuTTY-User-Key-File-") {
        return Err(format("это не ключ .ppk и не сессии PuTTY"));
    }
    key_file(input, Source::Putty)
}

pub fn is_reg(text: &str) -> bool {
    (text.starts_with("Windows Registry Editor") || text.starts_with("REGEDIT4")) && text.contains(SESSIONS)
}

fn reg_sessions(text: &str) -> Result<Vec<PuttySession>> {
    let mut out = vec![];
    let mut current: Option<(String, BTreeMap<String, String>)> = None;
    for line in text.lines().map(str::trim).chain(["["]) {
        if let Some(path) = line.strip_prefix('[') {
            if let Some((name, v)) = current.take() {
                out.push(session(&name, |n| v.get(n).cloned()));
            }
            if out.len() > MAX_ITEMS {
                return Err(Error::TooLarge("слишком много сессий".into()));
            }
            let name = path.trim_end_matches(']').split_once(SESSIONS).and_then(|(_, r)| r.strip_prefix('\\'));
            current = name.map(|n| (n.to_owned(), BTreeMap::new()));
        } else if let Some((_, map)) = &mut current
            && let Some((name, value)) = line.split_once('=')
        {
            let unquote = |s: &str| s.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(s).to_owned();
            let value = match value.strip_prefix("dword:") {
                Some(hex) => u32::from_str_radix(hex, 16).unwrap_or(0).to_string(),
                None => unquote(value).replace("\\\\", "\\").replace("\\\"", "\""),
            };
            map.insert(unquote(name), value);
        }
    }
    Ok(out)
}

/// Сессия из значений реестра. Имя хранится с процентным кодированием.
fn session(name: &str, get: impl Fn(&str) -> Option<String>) -> PuttySession {
    let text = |n: &str| get(n).unwrap_or_default();
    let number = |n: &str| get(n).and_then(|v| v.parse::<u32>().ok()).unwrap_or(0);
    let mut jump = String::new();
    // 6 — «SSH to proxy and use port forwarding».
    if number("ProxyMethod") == 6 && !text("ProxyHost").is_empty() {
        if !text("ProxyUsername").is_empty() {
            jump = format!("{}@", text("ProxyUsername"));
        }
        jump += &text("ProxyHost");
        // 80 — значение поля по умолчанию для HTTP-прокси, для SSH оно означает «не задан».
        if !matches!(number("ProxyPort"), 0 | 22 | 80) {
            jump += &format!(":{}", number("ProxyPort"));
        }
    }
    PuttySession {
        name: percent_decode(name),
        host: text("HostName"),
        port: u16::try_from(number("PortNumber")).unwrap_or(0),
        user: text("UserName"),
        protocol: text("Protocol"),
        key_file: text("PublicKeyFile"),
        key: None,
        jump,
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let hex = |i: usize| b.get(i).and_then(|c| char::from(*c).to_digit(16));
    let mut out = vec![];
    let mut i = 0;
    while i < b.len() {
        match (b[i], hex(i + 1), hex(i + 2)) {
            (b'%', Some(h), Some(l)) => {
                out.push((h * 16 + l) as u8);
                i += 3;
            }
            (c, ..) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Читает сессии PuTTY текущего пользователя. Реестр открывается только на чтение.
#[cfg(windows)]
pub fn read_putty_sessions() -> Result<Vec<PuttySession>> {
    use std::io::Read;

    use winreg::{
        RegKey,
        enums::{HKEY_CURRENT_USER, KEY_READ},
    };

    let root = match RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(SESSIONS, KEY_READ) {
        Ok(k) => k,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(e.into()),
    };
    let mut out = vec![];
    for name in root.enum_keys().take(MAX_ITEMS).flatten() {
        let Ok(k) = root.open_subkey_with_flags(&name, KEY_READ) else {
            continue;
        };
        let mut s =
            session(&name, |n| k.get_value::<String, _>(n).ok().or_else(|| k.get_value::<u32, _>(n).ok().map(|v| v.to_string())));
        // Сетевые пути не открываем: обращение к чужому серверу раскрыло бы учётные данные Windows.
        if !s.key_file.is_empty() && !s.key_file.starts_with(['\\', '/']) {
            let mut text = Zeroizing::new(String::new());
            let read = std::fs::File::open(&s.key_file).and_then(|f| f.take(keys::MAX_KEY as u64 + 1).read_to_string(&mut text));
            if read.is_ok() && keys::looks_like_key(text.as_bytes()) {
                s.key = Some(text);
            }
        }
        out.push(s);
    }
    Ok(out)
}
