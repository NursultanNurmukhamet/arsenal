//! Произвольные CSV и JSON с сопоставлением столбцов, а также собственный CSV Arsenal.

use std::collections::{BTreeMap, HashSet};

use arsenal_core::model::{ENV_PREFIX, Kind, S_PRIVATE_KEY};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    ImportItem, Input, Parsed, Source, arsenal_json,
    common::{self, Linker, MAX_ITEMS, OTP, PASSWORD, VALUE, has_plain_secrets, item, parse_address, parsed, some},
    csv_import::{self, Table, bad_row},
    error::{Error, Result, format},
    keys,
};

/// Поля, с которыми можно сопоставить столбец. Кроме них допустимы `attr.ИМЯ`, `secret.ИМЯ` и `env.ИМЯ`;
/// пустая строка означает «не импортировать».
pub const FIELDS: [&str; 16] = [
    "title",
    "username",
    "password",
    "url",
    "notes",
    "tags",
    "group",
    "host",
    "port",
    "kind",
    "expires",
    "favorite",
    "otp",
    "private_key",
    "value",
    "passphrase",
];

const MAX_COLUMNS: usize = 512;

/// Столбцы собственного CSV, см. `export::csv`.
pub const OWN_COLUMNS: [&str; 17] = [
    "id", "kind", "group", "title", "username", "password", "url", "notes", "tags", "host", "port", "expires", "favorite",
    "color", "attrs", "secrets", "escaped",
];

/// Угадывает поле по имени столбца. Неизвестные столбцы становятся секретами с тем же именем:
/// так ничего не теряется и не показывается открыто.
pub fn guess_mapping(columns: &[String]) -> BTreeMap<String, String> {
    let mut used = HashSet::new();
    columns
        .iter()
        .filter(|c| !c.is_empty())
        .map(|c| {
            let last = c.rsplit('.').next().unwrap_or(c).to_lowercase();
            let field = match last.replace([' ', '-'], "_").as_str() {
                "title" | "name" | "account" | "название" | "имя" => "title",
                "username" | "user" | "login" | "user_name" | "login_name" | "логин" | "пользователь" => {
                    "username"
                }
                "password" | "pass" | "pwd" | "пароль" => "password",
                "url" | "uri" | "website" | "web_site" | "site" | "сайт" | "адрес" => "url",
                "notes" | "note" | "comment" | "comments" | "description" | "заметки" | "комментарий" => {
                    "notes"
                }
                "tags" | "labels" | "теги" => "tags",
                "group" | "folder" | "grouping" | "category" | "группа" | "папка" => "group",
                "host" | "hostname" | "ip" | "ip_address" | "server" | "хост" | "сервер" => "host",
                "port" | "порт" => "port",
                "kind" | "type" | "тип" => "kind",
                "expires" | "expiry" | "expiration" => "expires",
                "favorite" | "fav" => "favorite",
                "totp" | "otp" | "otpauth" => "otp",
                "private_key" | "privatekey" => "private_key",
                "passphrase" => "passphrase",
                "token" | "api_key" | "value" => "value",
                _ => "",
            };
            let field = if field.is_empty() || !used.insert(field) { format!("secret.{c}") } else { field.to_owned() };
            (c.clone(), field)
        })
        .collect()
}

fn valid_target(t: &str) -> bool {
    let prefixed = |p: &&str| t.len() > p.len() && t.starts_with(*p);
    t.is_empty() || FIELDS.contains(&t) || ["attr.", "secret.", ENV_PREFIX].iter().any(prefixed)
}

/// Сопоставление «столбец -> поле». Обратное направление тоже понимаем: их легко перепутать.
fn mapping(columns: &[String], given: Option<&BTreeMap<String, String>>) -> Result<BTreeMap<String, String>> {
    let Some(given) = given else {
        return Ok(guess_mapping(columns));
    };
    let has = |c: &String| columns.contains(c);
    given
        .iter()
        .map(|(a, b)| if !has(a) && has(b) { (b.clone(), a.clone()) } else { (a.clone(), b.clone()) })
        .map(|(column, field)| match valid_target(&field) {
            true => Ok((column, field)),
            false => Err(Error::Invalid(format!("неизвестное поле в сопоставлении: {field}"))),
        })
        .collect()
}

fn row_item(cells: &[(&str, &str)]) -> ImportItem {
    let get = |n: &str| cells.iter().find(|(f, v)| *f == n && !v.trim().is_empty()).map(|(_, v)| *v);
    let is_key = |v: &str| keys::looks_like_key(v.as_bytes());
    let kind = match get("kind").and_then(|k| Kind::parse(&k.trim().to_lowercase())) {
        Some(k) => k,
        None if get("private_key").is_some_and(is_key) => Kind::SshKey,
        None if get("host").is_some() => Kind::Server,
        None if get("password").is_none() && get("value").is_some() => Kind::Token,
        None => Kind::Password,
    };
    let mut i = item(kind);
    for (field, value) in cells.iter().filter(|(_, v)| !v.trim().is_empty()) {
        match *field {
            "title" => i.patch.title = some(value),
            "username" => i.patch.username = some(value),
            "password" => i.secret(PASSWORD, value),
            "url" => i.patch.url = some(value),
            "notes" => i.set_notes(value),
            "tags" => i.patch.tags = common::tags(value, &[',', ';']),
            "group" => i.group = common::path(value, '/'),
            "host" => match parse_address(value) {
                Some(a) if kind == Kind::Server => i.server_from(&a),
                _ => i.attr("host", value.trim()),
            },
            "port" => i.attr("port", value.trim()),
            "expires" => i.patch.expires = common::date(value).map(Some),
            "favorite" => i.patch.favorite = common::truthy(value).then_some(true),
            "otp" => i.secret(OTP, value),
            "value" => i.secret(VALUE, value),
            "private_key" if kind == Kind::SshKey && is_key(value) => {
                keys::import(value, get("passphrase")).fill(&mut i);
            }
            "private_key" => i.secret(S_PRIVATE_KEY, value),
            "passphrase" if kind == Kind::SshKey => i.secret(PASSWORD, value),
            "passphrase" => i.secret("passphrase", value),
            f => {
                if let Some(n) = f.strip_prefix("attr.") {
                    i.attr(n, value);
                } else if let Some(n) = f.strip_prefix("secret.") {
                    i.secret(n, value);
                } else if f.starts_with(ENV_PREFIX) {
                    i.secret(f, value);
                }
            }
        }
    }
    i
}

pub fn parse_csv(input: &Input) -> Result<Parsed> {
    let t = csv_import::table(input.bytes)?;
    if input.mapping.is_none() && OWN_COLUMNS.iter().all(|c| t.columns.iter().any(|x| x == c)) {
        return Ok(own_csv(&t));
    }
    let map = mapping(&t.columns, input.mapping)?;
    let row = |r: &csv_import::Row| {
        if r.bad {
            return bad_row(r.line);
        }
        let cells = t.columns.iter().zip(&r.cells).filter_map(|(c, v)| Some((map.get(c)?.as_str(), v.as_str())));
        row_item(&cells.collect::<Vec<_>>())
    };
    let items: Vec<_> = t.rows.iter().map(row).collect();
    let plaintext = has_plain_secrets(&items);
    Ok(Parsed { plaintext, columns: Some(t.columns), ..parsed(Source::Csv, items) })
}

fn own_csv(t: &Table) -> Parsed {
    let mut out = Linker::default();
    for r in &t.rows {
        if r.bad {
            out.push(None, bad_row(r.line));
            continue;
        }
        let raw = |n: &str| t.columns.iter().zip(&r.cells).find(|(c, _)| *c == n).map_or("", |(_, v)| v.as_str());
        let escaped: Vec<&str> = raw("escaped").split(' ').collect();
        let get = |n: &str| {
            let v = raw(n);
            if escaped.contains(&n) { v.strip_prefix('\'').unwrap_or(v) } else { v }
        };
        let mut i = item(Kind::parse(get("kind")).unwrap_or(Kind::Password));
        i.patch.title = some(get("title"));
        i.patch.username = some(get("username"));
        i.patch.url = some(get("url"));
        i.patch.color = some(get("color"));
        i.patch.tags = common::tags(get("tags"), &[',']);
        i.patch.favorite = common::truthy(get("favorite")).then_some(true);
        i.patch.expires = common::date(get("expires")).map(Some);
        i.group = common::path(get("group"), '/');
        i.set_notes(get("notes"));
        i.secret(PASSWORD, get("password"));
        for (column, secret) in [("attrs", false), ("secrets", true)] {
            let v = get(column);
            if v.is_empty() {
                continue;
            }
            match serde_json::from_str::<BTreeMap<String, String>>(v) {
                Ok(mut m) if secret => {
                    m.iter().for_each(|(k, v)| i.secret(k, v));
                    m.values_mut().for_each(Zeroize::zeroize);
                }
                Ok(m) => m.iter().for_each(|(k, v)| i.attr(k, v)),
                Err(_) => i.error = Some(format!("столбец {column} повреждён")),
            }
        }
        i.attr("host", get("host"));
        i.attr("port", get("port"));
        out.push(some(get("id")), i);
    }
    let items = out.finish();
    let plaintext = has_plain_secrets(&items);
    Parsed { plaintext, ..parsed(Source::Csv, items) }
}

pub fn parse_json(input: &Input) -> Result<Parsed> {
    let text = common::text(input.bytes)?;
    let mut doc: Value = serde_json::from_str(&text).map_err(|_| format("JSON"))?;
    if doc.get(arsenal_json::MARKER).is_some() {
        return arsenal_json::parse(&Input { bytes: text.as_bytes(), ..*input });
    }
    let result = json_rows(&doc, input.mapping);
    wipe(&mut doc);
    result
}

/// Затирает строки документа. Глубина ограничена самим serde_json (128 уровней).
pub fn wipe(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe),
        Value::Object(o) => o.values_mut().for_each(wipe),
        _ => {}
    }
}

fn json_rows(doc: &Value, given: Option<&BTreeMap<String, String>>) -> Result<Parsed> {
    // Массив объектов, объект с одним таким массивом, словарь «имя -> объект» или один плоский объект.
    let mut rows: Vec<(Option<&str>, &Value)> = vec![];
    match doc {
        Value::Array(a) => rows.extend(a.iter().map(|v| (None, v))),
        Value::Object(o) => {
            let with_objects = |v: &&Value| v.as_array().is_some_and(|a| a.iter().any(Value::is_object));
            let arrays: Vec<_> = o.values().filter(with_objects).collect();
            if let [Value::Array(a)] = arrays.as_slice() {
                rows.extend(a.iter().map(|v| (None, v)));
            } else if !o.is_empty() && o.values().all(Value::is_object) {
                rows.extend(o.iter().map(|(k, v)| (Some(k.as_str()), v)));
            } else {
                rows.push((None, doc));
            }
        }
        _ => return Err(format("в JSON нет записей")),
    }
    if rows.len() > MAX_ITEMS {
        return Err(Error::TooLarge("слишком много записей".into()));
    }
    let mut columns: Vec<String> = vec![];
    let mut known = HashSet::new();
    let mut flat = vec![];
    for (name, v) in rows {
        let cells = v.as_object().map(flatten);
        for (c, _) in cells.iter().flatten() {
            if known.insert(c.clone()) {
                columns.push(c.clone());
            }
        }
        flat.push((name, cells));
    }
    if columns.len() > MAX_COLUMNS {
        return Err(Error::TooLarge("слишком много разных полей".into()));
    }
    let map = mapping(&columns, given)?;
    let mut items = vec![];
    for (n, (name, cells)) in flat.iter().enumerate() {
        let Some(cells) = cells else {
            items.push(common::error_item(Kind::Password, format!("Запись {}", n + 1), "ожидался объект JSON"));
            continue;
        };
        let cells = cells.iter().filter_map(|(c, v)| Some((map.get(c)?.as_str(), v.as_str())));
        let mut i = row_item(&cells.collect::<Vec<_>>());
        if i.title().is_empty() {
            i.patch.title = name.and_then(some);
        }
        items.push(i);
    }
    let plaintext = has_plain_secrets(&items);
    Ok(Parsed { plaintext, columns: Some(columns), ..parsed(Source::Json, items) })
}

/// Вложенный объект раскрывается на один уровень как `поле.подполе`, более глубокие значения остаются JSON.
fn flatten(o: &serde_json::Map<String, Value>) -> Vec<(String, Zeroizing<String>)> {
    let scalar = |v: &Value| {
        Zeroizing::new(match v {
            Value::Null => String::new(),
            Value::String(s) => s.clone(),
            Value::Array(a) if a.iter().all(Value::is_string) => a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(","),
            v => v.to_string(),
        })
    };
    let mut out = vec![];
    for (k, v) in o {
        match v {
            Value::Object(inner) => out.extend(inner.iter().map(|(n, v)| (format!("{k}.{n}"), scalar(v)))),
            v => out.push((k.clone(), scalar(v))),
        }
    }
    out
}
