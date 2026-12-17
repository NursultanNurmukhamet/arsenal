//! CSV известных менеджеров паролей.

use std::collections::HashMap;

use arsenal_core::model::Kind;
use zeroize::Zeroizing;

use crate::{
    ImportItem, Input, Parsed, Source,
    common::{self, MAX_ITEMS, OTP, PASSWORD, error_item, has_plain_secrets, item, parsed, some, ssh_url},
    error::{Error, Result, format},
    keys,
};

const MAX_COLUMNS: usize = 512;

/// Таблица CSV. Строки с другим числом столбцов остаются с пометкой.
pub struct Table {
    pub columns: Vec<String>,
    pub rows: Vec<Row>,
}

pub struct Row {
    pub line: u64,
    pub cells: Vec<Zeroizing<String>>,
    pub bad: bool,
}

/// Строка по именам столбцов без учёта регистра.
struct Named<'a> {
    index: &'a HashMap<String, usize>,
    row: &'a Row,
}

impl Named<'_> {
    /// Первое непустое значение среди вариантов имени столбца.
    fn get(&self, names: &[&str]) -> &str {
        names
            .iter()
            .filter_map(|n| self.row.cells.get(*self.index.get(*n)?))
            .map(|v| v.as_str())
            .find(|v| !v.is_empty())
            .unwrap_or("")
    }
}

fn delimiter(text: &str) -> u8 {
    let line = text.lines().next().unwrap_or("");
    let count = |c: u8| {
        let mut quoted = false;
        line.bytes()
            .filter(|b| {
                quoted ^= *b == b'"';
                !quoted && *b == c
            })
            .count()
    };
    b",;\t".iter().copied().max_by_key(|c| (count(*c), *c == b',')).unwrap_or(b',')
}

pub fn table(bytes: &[u8]) -> Result<Table> {
    let text = common::text(bytes)?;
    let mut reader =
        csv::ReaderBuilder::new().flexible(true).has_headers(false).delimiter(delimiter(&text)).from_reader(text.as_bytes());
    let mut columns: Vec<String> = vec![];
    let mut rows = vec![];
    for (n, rec) in reader.records().enumerate() {
        let rec = rec.map_err(|_| format("CSV"))?;
        if n == 0 {
            columns = rec.iter().map(|c| c.trim().to_owned()).collect();
            if columns.len() > MAX_COLUMNS {
                return Err(Error::TooLarge("слишком много столбцов".into()));
            }
            continue;
        }
        if rec.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        if rows.len() >= MAX_ITEMS {
            return Err(Error::TooLarge("слишком много строк".into()));
        }
        rows.push(Row {
            line: rec.position().map_or(n as u64 + 1, |p| p.line()),
            bad: rec.len() != columns.len(),
            cells: rec.iter().take(MAX_COLUMNS).map(|c| Zeroizing::new(c.to_owned())).collect(),
        });
    }
    if columns.iter().all(|c| c.is_empty()) {
        return Err(format("в CSV нет строки заголовков"));
    }
    Ok(Table { columns, rows })
}

pub fn bad_row(line: u64) -> ImportItem {
    error_item(Kind::Password, format!("Строка {line}"), "число столбцов не совпадает с заголовком")
}

/// Разбирает таблицу построчно; `need` — столбцы, без которых это другой формат.
fn each(source: Source, input: &Input, need: &[&[&str]], f: impl Fn(&Named) -> Option<ImportItem>) -> Result<Parsed> {
    let t = table(input.bytes)?;
    let mut index = HashMap::new();
    for (n, c) in t.columns.iter().enumerate() {
        index.entry(c.to_lowercase()).or_insert(n);
    }
    if need.iter().any(|any| !any.iter().any(|n| index.contains_key(*n))) {
        return Err(format("в файле нет ожидаемых столбцов"));
    }
    let items: Vec<_> = t
        .rows
        .iter()
        .filter_map(|row| if row.bad { Some(bad_row(row.line)) } else { f(&Named { index: &index, row }) })
        .collect();
    let plaintext = has_plain_secrets(&items);
    Ok(Parsed { plaintext, ..parsed(source, items) })
}

fn login(title: &str, user: &str, password: &str, url: &str, notes: &str) -> ImportItem {
    let mut i = item(Kind::Password);
    i.patch.title = some(title);
    i.patch.username = some(user);
    i.patch.url = some(url);
    i.secret(PASSWORD, password);
    i.set_notes(notes);
    if let Some(a) = ssh_url(url) {
        i.server_from(&a);
    }
    i
}

pub fn keepass(input: &Input) -> Result<Parsed> {
    const USER: [&str; 2] = ["username", "login name"];
    const TITLE: [&str; 2] = ["title", "account"];
    let mut p = each(Source::KeepassCsv, input, &[&TITLE, &USER, &["password"]], |r| {
        let mut i =
            login(r.get(&TITLE), r.get(&USER), r.get(&["password"]), r.get(&["url", "web site"]), r.get(&["notes", "comments"]));
        i.secret(OTP, r.get(&["totp"]));
        i.group = common::path(r.get(&["group"]), '/');
        Some(i)
    })?;
    // KeePassXC пишет путь вместе с именем корневой группы, оно одно на весь файл.
    let mut roots = p.items.iter().filter(|i| i.error.is_none()).map(|i| i.group.first());
    if let Some(Some(first)) = roots.next()
        && roots.all(|r| r == Some(first))
    {
        p.items.iter_mut().filter(|i| !i.group.is_empty()).for_each(|i| drop(i.group.remove(0)));
    }
    Ok(p)
}

pub fn browser(input: &Input) -> Result<Parsed> {
    each(Source::BrowserCsv, input, &[&["url"], &["username"], &["password"]], |r| {
        Some(login(
            r.get(&["name", "title"]),
            r.get(&["username"]),
            r.get(&["password"]),
            r.get(&["url"]),
            r.get(&["note", "notes"]),
        ))
    })
}

pub fn bitwarden(input: &Input) -> Result<Parsed> {
    each(Source::BitwardenCsv, input, &[&["type"], &["name"], &["login_password"]], |r| {
        let url = r.get(&["login_uri"]);
        let mut i = if r.get(&["type"]) == "note" {
            let mut i = item(Kind::Note);
            i.patch.title = some(r.get(&["name"]));
            i.set_notes(r.get(&["notes"]));
            i
        } else {
            // Несколько адресов записаны через запятую.
            let first = url.split(',').next().unwrap_or("");
            login(r.get(&["name"]), r.get(&["login_username"]), r.get(&["login_password"]), first, r.get(&["notes"]))
        };
        for (n, u) in url.split(',').enumerate().skip(1) {
            i.attr(&format!("url {}", n + 1), u.trim());
        }
        i.secret(OTP, r.get(&["login_totp"]));
        i.group = common::path(r.get(&["folder", "collections"]), '/');
        i.patch.favorite = common::truthy(r.get(&["favorite"])).then_some(true);
        // Тип поля в CSV не записан, поэтому все поля считаем секретными.
        for line in r.get(&["fields"]).lines() {
            match line.split_once(": ") {
                Some((n, v)) => i.secret(n, v),
                None => i.secret("field", line),
            }
        }
        Some(i)
    })
}

pub fn onepassword(input: &Input) -> Result<Parsed> {
    const KNOWN: [&[&str]; 9] = [
        &["title", "name"],
        &["username", "login"],
        &["password"],
        &["url", "website", "urls"],
        &["otpauth", "one-time password", "otp"],
        &["favorite"],
        &["archived"],
        &["tags"],
        &["notes", "notesplain"],
    ];
    let [title, user, password, url, otp, favorite, archived, tags, notes] = KNOWN;
    let mut p = each(Source::OnepasswordCsv, input, &[title, password], |r| {
        let mut i = login(r.get(title), r.get(user), r.get(password), r.get(url), r.get(notes));
        i.secret(OTP, r.get(otp));
        i.patch.favorite = common::truthy(r.get(favorite)).then_some(true);
        i.patch.tags = common::tags(r.get(tags), &[';', ',']);
        if common::truthy(r.get(archived)) {
            i.patch.tags.get_or_insert_default().push("archived".into());
        }
        let mut extra: Vec<_> = r.index.iter().filter(|(n, _)| !KNOWN.iter().any(|k| k.contains(&n.as_str()))).collect();
        extra.sort();
        for (name, at) in extra {
            i.secret(name, r.row.cells.get(*at).map_or("", |v| v.as_str()));
        }
        Some(i)
    })?;
    p.source = Source::OnepasswordCsv;
    Ok(p)
}

pub fn lastpass(input: &Input) -> Result<Parsed> {
    each(Source::LastpassCsv, input, &[&["url"], &["extra"], &["grouping"]], |r| {
        let (name, extra) = (r.get(&["name"]), r.get(&["extra"]));
        let mut i = if r.get(&["url"]).trim_end_matches('/') == "http://sn" {
            secure_note(name, extra)
        } else {
            let mut i = login(name, r.get(&["username"]), r.get(&["password"]), r.get(&["url"]), extra);
            i.secret(OTP, r.get(&["totp"]));
            i
        };
        i.group = common::path(r.get(&["grouping"]), '\\');
        i.patch.favorite = common::truthy(r.get(&["fav"])).then_some(true);
        Some(i)
    })
}

/// Защищённые заметки LastPass: шаблоны «Server» и «SSH Key» пишутся строками `Поле:значение`.
fn secure_note(name: &str, extra: &str) -> ImportItem {
    const FIELDS: [&str; 12] = [
        "NoteType",
        "Language",
        "Hostname",
        "Username",
        "Password",
        "Notes",
        "Bit Strength",
        "Format",
        "Passphrase",
        "Private Key",
        "Public Key",
        "Date",
    ];
    let mut fields: HashMap<&str, String> = HashMap::new();
    let mut current = "";
    for line in extra.lines() {
        match line.split_once(':') {
            // После «Notes» идёт произвольный текст до конца.
            Some((n, v)) if current != "Notes" && FIELDS.contains(&n) => {
                current = n;
                fields.insert(n, v.to_owned());
            }
            _ => {
                let v = fields.entry(current).or_default();
                v.push('\n');
                v.push_str(line);
            }
        }
    }
    let get = |n: &str| fields.get(n).map_or("", |s| s.trim());
    let mut i = match get("NoteType") {
        "Server" => {
            let mut i = item(Kind::Server);
            i.attr("host", get("Hostname"));
            i.patch.username = some(get("Username"));
            i.secret(PASSWORD, get("Password"));
            i.set_notes(get("Notes"));
            i
        }
        "SSH Key" if keys::looks_like_key(get("Private Key").as_bytes()) => {
            let mut i = item(Kind::SshKey);
            keys::import(get("Private Key"), some(get("Passphrase")).as_deref()).fill(&mut i);
            i.attr("hostname", get("Hostname"));
            i.set_notes(get("Notes"));
            i
        }
        _ => {
            let mut i = item(Kind::Note);
            i.set_notes(extra);
            i
        }
    };
    i.patch.title = some(name);
    i
}
