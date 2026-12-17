//! Определение формата по содержимому, затем по имени файла.

use serde_json::Value;

use crate::{Input, Source, ansible, arsenal_json, base_name, common, keepass::MAGIC, keys, putty};

pub fn detect(input: &Input) -> Option<Source> {
    let b = input.bytes;
    let name = base_name(input.file_name).to_lowercase();
    let ext = name.rsplit_once('.').map_or("", |(_, e)| e);
    if b.starts_with(&MAGIC) {
        return Some(Source::Kdbx);
    }
    if b.starts_with(b"PK\x03\x04") {
        return Some(Source::Onepassword1pux);
    }
    if keys::looks_like_key(b) {
        let ppk = b.trim_ascii_start().starts_with(b"PuTTY");
        return Some(if ppk { Source::Putty } else { Source::SshDir });
    }
    let text = common::text(b).ok()?;
    let start = text.trim_start();
    if putty::is_reg(&text) {
        return Some(Source::Putty);
    }
    if start.starts_with('<') {
        return start.contains("<KeePassFile").then_some(Source::KeepassXml);
    }
    if start.starts_with(['{', '['])
        && let Ok(doc) = serde_json::from_str::<Value>(&text)
    {
        return Some(json(&doc));
    }
    match name.as_str() {
        "config" | "ssh_config" => return Some(Source::SshDir),
        "hosts" | "inventory" => return Some(Source::Ansible),
        _ if name.starts_with("known_hosts") => return Some(Source::KnownHosts),
        _ if name == ".env" || name.starts_with(".env.") || ext == "env" => {
            return Some(Source::Dotenv);
        }
        _ => {}
    }
    match ext {
        "csv" | "tsv" => return Some(csv(&text)),
        "yml" | "yaml" | "ini" => return Some(Source::Ansible),
        _ => {}
    }
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with(['#', ';'])).take(50);
    let first = lines.next()?;
    let key =
        |l: &str| l.split_whitespace().skip(1).any(|w| w.starts_with("AAAA")) && (l.contains(" ssh-") || l.contains(" ecdsa-"));
    if key(first) {
        return Some(Source::KnownHosts);
    }
    if first.get(..5).is_some_and(|h| h.eq_ignore_ascii_case("host ")) {
        return Some(Source::SshDir);
    }
    match csv(first) {
        Source::Csv => {}
        known => return Some(known),
    }
    if first.starts_with('[') || first.contains(" ansible_") || (!ansible::looks_ini(&text) && text.contains("hosts:")) {
        return Some(Source::Ansible);
    }
    let assign =
        |l: &str| l.split_once('=').is_some_and(|(n, _)| common::is_env_name(n.trim().trim_start_matches("export ").trim()));
    if assign(first) {
        return Some(Source::Dotenv);
    }
    first.contains([',', ';', '\t']).then_some(Source::Csv)
}

fn json(doc: &Value) -> Source {
    let encrypted = doc.get("encrypted").is_some_and(Value::is_boolean);
    if doc.get(arsenal_json::MARKER).is_none()
        && encrypted
        && (doc.get("items").is_some() || doc.get("data").is_some() || doc["encrypted"] == true)
    {
        return Source::BitwardenJson;
    }
    Source::Json
}

/// Формат CSV по строке заголовков.
fn csv(text: &str) -> Source {
    let head = text.lines().next().unwrap_or("").to_lowercase().replace('"', "");
    let columns: Vec<&str> = head.split([',', ';', '\t']).map(str::trim).collect();
    let has = |names: &[&str]| names.iter().all(|n| columns.contains(n));
    if has(&["login_uri", "login_password"]) {
        Source::BitwardenCsv
    } else if has(&["url", "extra", "grouping"]) {
        Source::LastpassCsv
    } else if has(&["group", "title", "username", "password", "url", "notes", "totp"])
        || has(&["account", "login name", "password", "web site", "comments"])
    {
        Source::KeepassCsv
    } else if has(&["title", "otpauth"]) || has(&["title", "website", "username", "password"]) {
        Source::OnepasswordCsv
    } else if has(&["url", "username", "password", "httprealm"])
        || (columns.len() <= 5 && has(&["name", "url", "username", "password"]))
    {
        Source::BrowserCsv
    } else {
        Source::Csv
    }
}
