//! Bitwarden JSON: открытый и защищённый паролем.

use std::collections::{BTreeMap, HashMap};

use arsenal_core::{
    model::{EntryView, Kind, S_PRIVATE_KEY},
    vault::Vault,
};
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    ImportItem, Input, Parsed, Source,
    common::{self, Linker, MAX_ITEMS, NOTES, OTP, PASSWORD, has_plain_secrets, item, parsed, some, ssh_url},
    crypto::{BitwardenKdf, bitwarden_decrypt, bitwarden_keys},
    error::{Error, Result, format},
    generic::wipe,
    keys, ssh_config,
};

pub fn parse(input: &Input) -> Result<Parsed> {
    let text = common::text(input.bytes)?;
    let mut doc: Value = serde_json::from_str(&text).map_err(|_| format("JSON"))?;
    let encrypted = doc["encrypted"].as_bool() == Some(true);
    if encrypted {
        let plain = decrypt(&doc, input.password)?;
        doc = serde_json::from_slice(&plain).map_err(|_| format("содержимое экспорта Bitwarden"))?;
    }
    let result = items(&doc);
    wipe(&mut doc);
    let items = result?;
    Ok(Parsed { plaintext: !encrypted && has_plain_secrets(&items), ..parsed(Source::BitwardenJson, items) })
}

fn decrypt(doc: &Value, password: Option<&str>) -> Result<Zeroizing<Vec<u8>>> {
    if doc["passwordProtected"].as_bool() != Some(true) {
        return Err(Error::Unsupported("экспорт привязан к учётной записи Bitwarden; экспортируйте с защитой паролем".into()));
    }
    let password = password.filter(|p| !p.is_empty()).ok_or(Error::PasswordRequired)?;
    let text = |n: &str| doc[n].as_str().ok_or_else(|| format("экспорт Bitwarden"));
    let kdf = BitwardenKdf {
        kind: doc["kdfType"].as_u64().unwrap_or(u64::MAX),
        iterations: doc["kdfIterations"].as_u64().unwrap_or(0),
        memory_mib: doc["kdfMemory"].as_u64(),
        parallelism: doc["kdfParallelism"].as_u64(),
        salt: text("salt")?,
    };
    let keys = bitwarden_keys(password, &kdf)?;
    bitwarden_decrypt(text("encKeyValidation_DO_NOT_EDIT")?, &keys)?;
    bitwarden_decrypt(text("data")?, &keys)
}

fn s<'a>(v: &'a Value, name: &str) -> &'a str {
    v[name].as_str().unwrap_or("")
}

fn items(doc: &Value) -> Result<Vec<ImportItem>> {
    let list = doc["items"].as_array().ok_or_else(|| format("это не экспорт Bitwarden"))?;
    if list.len() > MAX_ITEMS {
        return Err(Error::TooLarge("слишком много записей".into()));
    }
    let names = |n: &str| -> HashMap<&str, &str> {
        doc[n].as_array().into_iter().flatten().map(|f| (s(f, "id"), s(f, "name"))).collect()
    };
    let (folders, collections) = (names("folders"), names("collections"));
    let mut out = Linker::default();
    for v in list {
        if !v["deletedDate"].is_null() {
            continue;
        }
        let mut i = one(v);
        let collection = || collections.get(v["collectionIds"].get(0)?.as_str()?);
        if let Some(path) = folders.get(s(v, "folderId")).or_else(collection) {
            i.group = common::path(path, '/');
        }
        out.push(some(s(v, "id")), i);
    }
    Ok(out.finish())
}

fn one(v: &Value) -> ImportItem {
    let (login, card, identity) = (&v["login"], &v["card"], &v["identity"]);
    let fields: Vec<(&str, &str, u64)> = v["fields"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|f| (s(f, "name"), s(f, "value"), f["type"].as_u64().unwrap_or(1)))
        .collect();
    let own = fields.iter().find(|f| f.0 == "arsenal.type").and_then(|f| Kind::parse(f.1));
    let mut i = item(own.unwrap_or(match v["type"].as_u64() {
        Some(1 | 3) => Kind::Password,
        Some(5) => Kind::SshKey,
        _ => Kind::Note,
    }));
    i.patch.title = some(s(v, "name"));
    i.patch.favorite = (v["favorite"].as_bool() == Some(true)).then_some(true);
    i.patch.username = some(s(login, "username"));
    i.secret(PASSWORD, s(login, "password"));
    i.secret(OTP, s(login, "totp"));
    let mut uris = login["uris"].as_array().into_iter().flatten().map(|u| s(u, "uri")).filter(|u| !u.is_empty());
    i.patch.url = uris.next().and_then(some);
    for (n, u) in uris.enumerate() {
        i.attr(&format!("url {}", n + 2), u);
    }
    i.set_notes(s(v, "notes"));
    for (name, value, kind) in &fields {
        match (*name, *kind) {
            // Тип 3 — ссылка на другое поле той же записи.
            ("arsenal.type", _) | (_, 3) => {}
            ("arsenal.tags", _) => i.patch.tags = common::tags(value, &[',']),
            ("arsenal.color", _) => i.patch.color = some(value),
            ("arsenal.expires", _) => i.patch.expires = common::date(value).map(Some),
            ("arsenal.url", _) => i.patch.url = some(value),
            ("arsenal.username", _) => i.patch.username = some(value),
            (n, 0 | 2) => i.attr(n, value),
            (n, _) => i.secret(n, value),
        }
    }
    i.attr("cardholderName", s(card, "cardholderName"));
    i.attr("brand", s(card, "brand"));
    for n in ["number", "expMonth", "expYear", "code"] {
        i.secret(n, s(card, n));
    }
    for (n, value) in identity.as_object().into_iter().flatten() {
        i.secret(n, value.as_str().unwrap_or(""));
    }
    let private = s(&v["sshKey"], "privateKey");
    if !private.is_empty() {
        let phrase = i.patch.secrets.get(PASSWORD).cloned();
        keys::import(private, phrase.as_ref().map(|p| p.as_str())).fill(&mut i);
    }
    if own.is_none()
        && let Some(a) = i.patch.url.as_deref().and_then(ssh_url)
    {
        i.server_from(&a);
    }
    i
}

/// Открытый экспорт Bitwarden. Типы и поля Arsenal пишутся настраиваемыми полями `arsenal.*`,
/// поэтому обратный импорт восстанавливает записи. Вложения этот формат не хранит.
pub fn export(vault: &Vault, views: &[EntryView], groups: &HashMap<Uuid, Vec<String>>) -> Result<Zeroizing<Vec<u8>>> {
    let mut folders: BTreeMap<String, String> = BTreeMap::new();
    let mut items = vec![];
    for e in views {
        let path = groups.get(&e.group).map(|p| p.join("/")).filter(|p| !p.is_empty());
        let folder = path.map(|p| folders.entry(p).or_insert_with(|| Uuid::new_v4().to_string()).clone());
        let mut secrets: BTreeMap<&str, Zeroizing<String>> = BTreeMap::new();
        for n in &e.secrets {
            secrets.insert(n, vault.secret(e.id, n)?);
        }
        let mut take = |n: &str| secrets.remove(n).map(|v| v.to_string());
        let notes = if e.kind == Kind::Note { take(NOTES) } else { some(&e.notes) };
        let mut fields = vec![field("arsenal.type", e.kind.as_str(), 0)];
        let mut doc = json!({
            "id": e.id, "organizationId": null, "folderId": folder, "collectionIds": null, "reprompt": 0,
            "name": e.title, "notes": notes, "favorite": e.favorite,
            "creationDate": e.created, "revisionDate": e.modified, "deletedDate": null, "passwordHistory": null,
        });
        let private = if e.kind == Kind::SshKey { take(S_PRIVATE_KEY) } else { None };
        let mut plain = |name: &str, value: &str| {
            if !value.is_empty() {
                fields.push(field(name, value, 0));
            }
        };
        if private.is_some() || e.kind == Kind::Note {
            plain("arsenal.username", &e.username);
            plain("arsenal.url", &e.url);
            if let Some(private) = private {
                doc["type"] = json!(5);
                doc["sshKey"] = json!({
                    "privateKey": private,
                    "publicKey": e.attrs.get("public_key").map_or("", String::as_str),
                    "keyFingerprint": e.attrs.get("fingerprint").map_or("", String::as_str),
                });
            } else {
                doc["type"] = json!(2);
                doc["secureNote"] = json!({ "type": 0 });
            }
        } else {
            let uri = some(&e.url).or_else(|| ssh_config::uri(e));
            if e.url.is_empty() && uri.is_some() {
                // Адрес ssh:// построен из host и port; при обратном импорте он не должен стать полем URL.
                fields.push(field("arsenal.url", "", 0));
            }
            doc["type"] = json!(1);
            doc["login"] = json!({
                "username": some(&e.username), "password": take(PASSWORD), "totp": take(OTP),
                "uris": uri.map(|u| vec![json!({ "match": null, "uri": u })]).unwrap_or_default(),
            });
        }
        let mut plain = |name: &str, value: &str| {
            if !value.is_empty() {
                fields.push(field(name, value, 0));
            }
        };
        plain("arsenal.tags", &e.tags.join(","));
        plain("arsenal.color", e.color.as_deref().unwrap_or(""));
        plain("arsenal.expires", &e.expires.map(|x| x.to_rfc3339()).unwrap_or_default());
        e.attrs.iter().for_each(|(n, v)| plain(&format!("arsenal.{n}"), v));
        fields.extend(secrets.iter().map(|(n, v)| field(n, v, 1)));
        doc["fields"] = Value::Array(fields);
        items.push(doc);
    }
    let folders: Vec<_> = folders.iter().map(|(name, id)| json!({ "id": id, "name": name })).collect();
    let mut doc = json!({ "encrypted": false, "folders": folders, "items": items });
    let out = serde_json::to_vec_pretty(&doc).map(Zeroizing::new);
    wipe(&mut doc);
    out.map_err(|_| Error::Invalid("не удалось записать JSON".into()))
}

fn field(name: &str, value: &str, kind: u8) -> Value {
    json!({ "name": name, "value": value, "type": kind, "linkedId": null })
}
