//! Собственный зашифрованный JSON.
//!
//! `{"arsenal_export": {заголовок}, "data": "<base64>"}`. Ключ: Argon2id от пароля, данные: XChaCha20-Poly1305.
//! Заголовок целиком входит в AAD в каноническом виде (поля в порядке объявления, без пробелов),
//! поэтому подмена параметров обнаруживается при расшифровке.

use std::collections::BTreeMap;

use arsenal_core::model::Kind;
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use chrono::{DateTime, Utc};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    Input, MAX_CONTAINER, Parsed, Source,
    common::{self, Linker, item, parsed},
    crypto::{self, b64, unb64},
    error::{Error, Result, format},
};

pub const MARKER: &str = "arsenal_export";
const VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    arsenal_export: Header,
    data: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    version: u32,
    kdf: String,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    salt: String,
    cipher: String,
    nonce: String,
}

#[derive(Serialize, Deserialize)]
pub struct Payload1 {
    pub entries: Vec<Entry>,
}

#[derive(Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub kind: Kind,
    pub title: String,
    pub username: String,
    pub url: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub group: Vec<String>,
    pub favorite: bool,
    pub color: Option<String>,
    pub expires: Option<DateTime<Utc>>,
    pub attrs: BTreeMap<String, String>,
    pub secrets: BTreeMap<String, String>,
    /// Содержимое в Base64.
    pub attachments: BTreeMap<String, String>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.secrets.values_mut().for_each(Zeroize::zeroize);
        self.attachments.values_mut().for_each(Zeroize::zeroize);
    }
}

fn aad(h: &Header) -> Result<Vec<u8>> {
    serde_json::to_vec(h).map_err(|_| format("заголовок"))
}

pub fn seal(entries: Vec<Entry>, password: &str) -> Result<Zeroizing<Vec<u8>>> {
    let (salt, nonce): ([u8; 16], [u8; 24]) = (rand::rng().random(), rand::rng().random());
    let header = Header {
        version: VERSION,
        kdf: "argon2id".into(),
        memory_kib: 64 * 1024,
        iterations: 3,
        parallelism: 4,
        salt: b64(&salt),
        cipher: "xchacha20-poly1305".into(),
        nonce: b64(&nonce),
    };
    let key = crypto::argon2id(password.as_bytes(), &salt, header.memory_kib, header.iterations, header.parallelism)?;
    let plain = Zeroizing::new(
        serde_json::to_vec(&Payload1 { entries }).map_err(|_| Error::Invalid("не удалось записать данные".into()))?,
    );
    let data = XChaCha20Poly1305::new_from_slice(&*key)
        .ok()
        .and_then(|c| c.encrypt(&XNonce::from(nonce), Payload { msg: &plain, aad: &aad(&header).ok()? }).ok())
        .ok_or_else(|| Error::Invalid("не удалось зашифровать данные".into()))?;
    let file = File { arsenal_export: header, data: b64(&data) };
    let out = serde_json::to_vec(&file).map_err(|_| Error::Invalid("не удалось записать данные".into()))?;
    if out.len() > MAX_CONTAINER {
        return Err(Error::TooLarge("используйте экспорт в KDBX".into()));
    }
    Ok(Zeroizing::new(out))
}

pub fn parse(input: &Input) -> Result<Parsed> {
    let file: File = serde_json::from_slice(input.bytes).map_err(|_| format("экспорт Arsenal"))?;
    let h = &file.arsenal_export;
    if h.version != VERSION || h.kdf != "argon2id" || h.cipher != "xchacha20-poly1305" {
        return Err(Error::Unsupported("файл создан более новой версией Arsenal".into()));
    }
    let password = input.password.filter(|p| !p.is_empty()).ok_or(Error::PasswordRequired)?;
    let (salt, nonce) = (unb64(&h.salt)?, unb64(&h.nonce)?);
    let nonce: [u8; 24] = nonce.try_into().map_err(|_| format("заголовок"))?;
    if !(8..=64).contains(&salt.len()) {
        return Err(format("заголовок"));
    }
    let data = unb64(&file.data)?;
    let key = crypto::argon2id(password.as_bytes(), &salt, h.memory_kib, h.iterations, h.parallelism)?;
    let plain = XChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|_| Error::WrongPassword)?
        .decrypt(&XNonce::from(nonce), Payload { msg: &data, aad: &aad(h)? })
        .map(Zeroizing::new)
        .map_err(|_| Error::WrongPassword)?;
    let payload: Payload1 = serde_json::from_slice(&plain).map_err(|_| format("содержимое экспорта Arsenal"))?;
    let mut out = Linker::default();
    for e in &payload.entries {
        let mut i = item(e.kind);
        i.patch.title = common::some(&e.title);
        i.patch.username = common::some(&e.username);
        i.patch.url = common::some(&e.url);
        i.patch.notes = (!e.notes.is_empty()).then(|| e.notes.clone());
        i.patch.tags = (!e.tags.is_empty()).then(|| e.tags.clone());
        i.patch.favorite = e.favorite.then_some(true);
        i.patch.color = e.color.clone();
        i.patch.expires = e.expires.map(Some);
        i.group = e.group.clone();
        e.attrs.iter().for_each(|(k, v)| i.attr(k, v));
        e.secrets.iter().for_each(|(k, v)| i.secret(k, v));
        for (name, data) in &e.attachments {
            match unb64(data) {
                Ok(d) => i.attachments.push((name.clone(), Zeroizing::new(d))),
                Err(_) => i.error = Some("вложение повреждено".into()),
            }
        }
        out.push(Some(e.id.clone()), i);
    }
    Ok(parsed(Source::Json, out.finish()))
}
