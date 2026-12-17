//! 1Password .1pux: ZIP с `export.data` и папкой `files`.

use std::io::{Cursor, Read};

use arsenal_core::model::Kind;
use serde_json::Value;
use zeroize::Zeroizing;
use zip::ZipArchive;

use crate::{
    ImportItem, Input, Parsed, Source,
    common::{MAX_ITEMS, OTP, PASSWORD, VALUE, has_plain_secrets, item, parse_address, parsed, some, ssh_url},
    error::{Error, Result, format},
    generic::wipe,
    keys,
};

const MAX_ENTRIES: usize = 20_000;
const MAX_FILE: u64 = 64 * 1024 * 1024;
const MAX_TOTAL: u64 = 256 * 1024 * 1024;
/// Текстовый JSON сжимается до ~50 раз; больше похоже на архивную бомбу.
const MAX_RATIO: u64 = 200;

struct Archive<'a> {
    zip: ZipArchive<Cursor<&'a [u8]>>,
    total: u64,
}

impl Archive<'_> {
    fn read(&mut self, index: usize) -> Result<Zeroizing<Vec<u8>>> {
        let f = self.zip.by_index(index).map_err(|_| format("архив 1pux"))?;
        // Заявленным в архиве размерам не верим, считаем прочитанное.
        let ratio = f.compressed_size().saturating_mul(MAX_RATIO).max(1 << 20);
        let limit = MAX_FILE.min(MAX_TOTAL.saturating_sub(self.total)).min(ratio);
        let mut out = Zeroizing::new(Vec::new());
        f.take(limit + 1).read_to_end(&mut out).map_err(|_| format("архив 1pux"))?;
        if out.len() as u64 > limit {
            return Err(Error::TooLarge("файл внутри архива 1pux".into()));
        }
        self.total += out.len() as u64;
        Ok(out)
    }
}

pub fn parse(input: &Input) -> Result<Parsed> {
    let zip = ZipArchive::new(Cursor::new(input.bytes)).map_err(|_| format("архив 1pux"))?;
    if zip.len() > MAX_ENTRIES {
        return Err(Error::TooLarge("слишком много файлов в архиве 1pux".into()));
    }
    let mut archive = Archive { zip, total: 0 };
    let index = archive.zip.index_for_name("export.data").ok_or_else(|| format("в архиве нет export.data"))?;
    let data = archive.read(index)?;
    let mut doc: Value = serde_json::from_slice(&data).map_err(|_| format("export.data"))?;
    let vaults: Vec<&Value> =
        doc["accounts"].as_array().into_iter().flatten().flat_map(|a| a["vaults"].as_array().into_iter().flatten()).collect();
    let mut items = vec![];
    for v in &vaults {
        let name = v["attrs"]["name"].as_str().unwrap_or("");
        for raw in v["items"].as_array().into_iter().flatten() {
            if items.len() >= MAX_ITEMS {
                return Err(Error::TooLarge("слишком много записей".into()));
            }
            let mut i = one(raw.get("item").unwrap_or(raw), &mut archive);
            // Единственное хранилище папкой не становится.
            i.group = if vaults.len() > 1 { some(name).into_iter().collect() } else { vec![] };
            items.push(i);
        }
    }
    wipe(&mut doc);
    let plaintext = has_plain_secrets(&items);
    Ok(Parsed { plaintext, ..parsed(Source::Onepassword1pux, items) })
}

fn s<'a>(v: &'a Value, name: &str) -> &'a str {
    v[name].as_str().unwrap_or("")
}

/// Значение поля секции и признак секретности. Неизвестные типы сохраняются секретом как JSON.
fn value(v: &Value) -> Option<(String, bool)> {
    const OPEN: [&str; 9] = ["string", "url", "email", "phone", "date", "monthYear", "menu", "address", "gender"];
    let (kind, v) = v.as_object()?.iter().next()?;
    let text = match v {
        Value::Null => return None,
        Value::String(s) => s.clone(),
        Value::Object(o) if kind == "email" => o.get("email_address")?.as_str()?.to_owned(),
        v => v.to_string(),
    };
    (!text.is_empty()).then_some((text, !OPEN.contains(&kind.as_str())))
}

fn one(v: &Value, archive: &mut Archive) -> ImportItem {
    let (overview, details) = (&v["overview"], &v["details"]);
    let mut i = item(match s(v, "categoryUuid") {
        "003" => Kind::Note,
        "110" => Kind::Server,
        "112" => Kind::Token,
        "114" => Kind::SshKey,
        _ => Kind::Password,
    });
    i.patch.title = some(s(overview, "title"));
    i.patch.url = some(s(overview, "url"));
    let tags: Vec<_> = overview["tags"].as_array().into_iter().flatten().filter_map(|t| some(t.as_str()?)).collect();
    i.patch.tags = (!tags.is_empty()).then_some(tags);
    if s(v, "state") == "archived" {
        i.patch.tags.get_or_insert_default().push("archived".into());
    }
    i.patch.favorite = v["favIndex"].as_i64().is_some_and(|n| n > 0).then_some(true);
    for (n, u) in overview["urls"].as_array().into_iter().flatten().enumerate().skip(1) {
        i.attr(&format!("url {}", n + 1), s(u, "url"));
    }
    for f in details["loginFields"].as_array().into_iter().flatten() {
        match s(f, "designation") {
            "username" => i.patch.username = some(s(f, "value")),
            "password" => i.secret(PASSWORD, s(f, "value")),
            _ => {}
        }
    }
    i.secret(PASSWORD, s(details, "password"));
    i.set_notes(s(details, "notesPlain"));

    let mut files: Vec<&Value> = vec![&details["documentAttributes"]];
    for section in details["sections"].as_array().into_iter().flatten() {
        for f in section["fields"].as_array().into_iter().flatten() {
            let raw = &f["value"];
            if raw["file"].is_object() {
                files.push(&raw["file"]);
            } else if raw["sshKey"].is_object() {
                let key = &raw["sshKey"];
                let text = key["privateKey"].as_str().or(key["metadata"]["privateKey"].as_str()).unwrap_or("");
                i.kind = Kind::SshKey;
                keys::import(text, None).fill(&mut i);
            } else if let Some((text, secret)) = value(raw) {
                section_field(&mut i, f, &text, secret);
            }
        }
    }
    for f in files {
        let (id, name) = (s(f, "documentId"), s(f, "fileName"));
        if id.is_empty() {
            continue;
        }
        let index = archive.zip.index_for_name(&format!("files/{id}__{name}"));
        match index.ok_or_else(|| format("вложение")).and_then(|n| archive.read(n)) {
            Ok(d) => i.attachments.push((some(name).unwrap_or_else(|| id.to_owned()), d)),
            Err(_) => i.error = Some("вложение не найдено или слишком большое".into()),
        }
    }
    if i.kind == Kind::Password
        && let Some(a) = i.patch.url.as_deref().and_then(ssh_url)
    {
        i.server_from(&a);
    }
    i
}

fn section_field(i: &mut ImportItem, f: &Value, text: &str, secret: bool) {
    let id = s(f, "id");
    if f["value"]["totp"].is_string() {
        return i.secret(OTP, text);
    }
    match (i.kind, id) {
        (Kind::Server, "url") => match ssh_url(text).or_else(|| parse_address(text)) {
            Some(a) => i.server_from(&a),
            None => i.patch.url = some(text),
        },
        (Kind::Server | Kind::Token, "username") if i.patch.username.is_none() => i.patch.username = some(text),
        (Kind::Server, "password") => i.secret(PASSWORD, text),
        (Kind::Token, "credential") => i.secret(VALUE, text),
        _ => {
            let title = some(s(f, "title")).unwrap_or_else(|| id.to_owned());
            if secret { i.secret(&title, text) } else { i.attr(&title, text) }
        }
    }
}
