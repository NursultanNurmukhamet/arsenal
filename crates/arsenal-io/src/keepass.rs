//! KDBX 3/4 и KDB.

use std::collections::HashSet;

use arsenal_core::keepass::{
    Database, DatabaseKey,
    config::{DatabaseConfig, KdfConfig, OuterCipherConfig},
    db::{DatabaseOpenError, EntryId, GroupId},
};
use arsenal_core::vault::Vault;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    Input, Parsed, Source,
    common::{RawEntry, RawField, from_keepass, parsed},
    error::{Error, Result, format},
};

pub const MAGIC: [u8; 4] = [0x03, 0xD9, 0xA2, 0x9A];
const MAX_AES_ROUNDS: u64 = 300_000_000;

pub fn parse(input: &Input) -> Result<Parsed> {
    let password = input.password.filter(|p| !p.is_empty()).ok_or(Error::PasswordRequired)?;
    let db = open(input.bytes, password)?;
    let trash: HashSet<GroupId> = db.recycle_bin().map(|g| descendants(&db, g.id())).unwrap_or_default();
    let mut entries: Vec<_> = db.iter_all_entries().filter(|e| !trash.contains(&e.parent().id())).collect();
    entries.sort_by_cached_key(|e| (e.get("Title").unwrap_or("").to_lowercase(), e.id().uuid()));
    let raw = entries
        .iter()
        .map(|e| {
            let mut fields: Vec<RawField> = e
                .fields
                .iter()
                .map(|(n, v)| RawField { name: n.clone(), value: Zeroizing::new(v.get().clone()), protected: v.is_protected() })
                .collect();
            fields.sort_by(|a, b| a.name.cmp(&b.name));
            let mut attachments: Vec<_> =
                e.attachments_named().map(|(n, a)| (n.to_owned(), Zeroizing::new(a.data.get().clone()))).collect();
            attachments.sort_by(|a, b| a.0.cmp(&b.0));
            RawEntry {
                id: e.id().uuid().to_string(),
                group: group_path(&db, e.parent().id()),
                fields,
                tags: e.tags.clone(),
                expires: (e.times.expires == Some(true)).then(|| e.times.expiry.and_utc()),
                attachments,
                missing: vec![],
                error: None,
            }
        })
        .collect();
    Ok(parsed(Source::Kdbx, from_keepass(raw)?))
}

/// Имена групп от корня (не включая его) до указанной.
pub fn group_path(db: &Database, id: GroupId) -> Vec<String> {
    let mut out = vec![];
    let mut at = db.group(id);
    while let Some(g) = at {
        let Some(parent) = g.parent().map(|p| p.id()) else {
            break;
        };
        out.push(g.name.clone());
        at = db.group(parent);
    }
    out.reverse();
    out
}

fn descendants(db: &Database, root: GroupId) -> HashSet<GroupId> {
    let mut out = HashSet::from([root]);
    let mut queue = vec![root];
    while let Some(id) = queue.pop() {
        if let Some(g) = db.group(id) {
            for child in g.group_ids().filter(|c| out.insert(*c)).collect::<Vec<_>>() {
                queue.push(child);
            }
        }
    }
    out
}

/// Проверяет заголовок и открывает базу в отдельном потоке с большим стеком: разбор XML в keepass рекурсивный,
/// а на испорченных данных крейт может запаниковать.
fn open(bytes: &[u8], password: &str) -> Result<Database> {
    check_header(bytes)?;
    let key = DatabaseKey::new().with_password(password);
    let result = std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(128 * 1024 * 1024)
            .spawn_scoped(s, || Database::parse(bytes, key))
            .map(|t| t.join())
    })?;
    // В старых форматах неверный пароль виден только по испорченному дополнению расшифрованных данных.
    let kdb = u32_at(bytes, 4) == Some(0xB54B_FB65);
    match result {
        Ok(Ok(db)) => Ok(db),
        Ok(Err(DatabaseOpenError::UnexpectedEof)) | Err(_) if kdb => Err(Error::WrongPassword),
        Ok(Err(DatabaseOpenError::Key(_) | DatabaseOpenError::Cryptography(_))) => Err(Error::WrongPassword),
        Ok(Err(DatabaseOpenError::UnsupportedVersion)) => Err(Error::Unsupported("версия базы KeePass".into())),
        // Текст ошибки библиотеки не показываем: в нём могут быть куски содержимого.
        Ok(Err(_)) | Err(_) => Err(format("база KeePass")),
    }
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

/// Длины полей и параметры KDF: keepass им доверяет, а файл может быть чужим.
fn check_header(b: &[u8]) -> Result<()> {
    let bad = || format("заголовок базы KeePass");
    let heavy = || Error::Unsupported("слишком тяжёлые параметры шифрования базы".into());
    if b.get(..4) != Some(&MAGIC) {
        return Err(bad());
    }
    match u32_at(b, 4).ok_or_else(bad)? {
        0xB54B_FB65 => {
            let rounds = u32_at(b, 120).ok_or_else(bad)?;
            return if u64::from(rounds) > MAX_AES_ROUNDS { Err(heavy()) } else { Ok(()) };
        }
        0xB54B_FB67 => {}
        _ => return Err(Error::Unsupported("версия базы KeePass".into())),
    }
    let major = u32_at(b, 8).ok_or_else(bad)? >> 16;
    let size = if major >= 4 { 4 } else { 2 };
    let mut at = 12usize;
    loop {
        let id = *b.get(at).ok_or_else(bad)?;
        let raw = b.get(at + 1..at + 1 + size).ok_or_else(bad)?;
        let len = raw.iter().rev().fold(0usize, |a, x| a << 8 | usize::from(*x));
        let start = at + 1 + size;
        let value = b.get(start..start.checked_add(len).ok_or_else(bad)?).ok_or_else(bad)?;
        at = start + len;
        match (id, major >= 4) {
            (0, _) => return Ok(()),
            (3, _) | (10, false) if len != 4 => return Err(bad()),
            (6, false) => {
                let rounds = u64::from_le_bytes(value.try_into().map_err(|_| bad())?);
                if rounds > MAX_AES_ROUNDS {
                    return Err(heavy());
                }
            }
            (11, true) => {
                let d = variant_dictionary(value).ok_or_else(bad)?;
                let get = |n: &str| d.iter().find(|(k, _)| *k == n.as_bytes()).map_or(0, |(_, v)| *v);
                let (memory, passes) = (get("M") / 1024 / 1024, get("I"));
                let lanes = get("P");
                if get("R") > MAX_AES_ROUNDS || memory > 2048 || memory.saturating_mul(passes) > 64 * 1024 || lanes > 64 {
                    return Err(heavy());
                }
                // Без нижней границы память в 0 даёт бесполезно долгий перебор итераций.
                if passes > 100_000 {
                    return Err(heavy());
                }
            }
            (12, true) => {
                variant_dictionary(value).ok_or_else(bad)?;
            }
            _ => {}
        }
    }
}

/// Числовые значения словаря; `None`, если длины не соответствуют типам.
fn variant_dictionary(b: &[u8]) -> Option<Vec<(&[u8], u64)>> {
    let mut out = vec![];
    let mut at = 2;
    loop {
        let kind = *b.get(at)?;
        if kind == 0 {
            return Some(out);
        }
        let key_len = u32_at(b, at + 1)? as usize;
        let key = b.get(at + 5..(at + 5).checked_add(key_len)?)?;
        at += 5 + key_len;
        let len = u32_at(b, at)? as usize;
        let value = b.get(at + 4..(at + 4).checked_add(len)?)?;
        at += 4 + len;
        let want = match kind {
            0x04 | 0x0C => 4,
            0x05 | 0x0D => 8,
            0x08 => 1,
            _ => len,
        };
        if len != want {
            return None;
        }
        if matches!(kind, 0x04 | 0x05) {
            out.push((key, value.iter().rev().fold(0u64, |a, x| a << 8 | u64::from(*x))));
        }
    }
}

/// Копия базы только с выбранными записями: поля, история, вложения, значки и группы сохраняются как есть.
pub fn export(vault: &Vault, ids: &HashSet<Uuid>, password: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut db = vault.database().clone();
    let drop: Vec<EntryId> = db.iter_all_entries().map(|e| e.id()).filter(|id| !ids.contains(&id.uuid())).collect();
    for id in drop {
        if let Some(e) = db.entry_mut(id) {
            e.remove();
        }
    }
    // Имена групп без выбранных записей тоже не должны уйти в файл.
    let root = db.root().id();
    let mut keep = HashSet::from([root]);
    let parents: Vec<GroupId> = db.iter_all_entries().map(|e| e.parent().id()).collect();
    for mut id in parents {
        while keep.insert(id) {
            match db.group(id).and_then(|g| g.parent().map(|p| p.id())) {
                Some(p) => id = p,
                None => break,
            }
        }
    }
    let groups: Vec<GroupId> = db.iter_all_groups().map(|g| g.id()).filter(|g| !keep.contains(g)).collect();
    for id in groups {
        if let Some(g) = db.group_mut(id) {
            g.remove();
        }
    }
    db.deleted_objects.clear();
    db.remove_unused_attachments();
    let unused: Vec<_> = db.iter_all_custom_icons().map(|i| i.id()).collect();
    for id in unused {
        let used = db.iter_all_entries().any(|e| uses_icon(e.icon(), id))
            || db.iter_all_groups().any(|g| uses_icon(g.icon(), id))
            || db.custom_icon(id).is_some_and(|i| i.entries(true).next().is_some());
        if !used && let Some(i) = db.custom_icon_mut(id) {
            i.remove();
        }
    }

    let mut config = DatabaseConfig::default();
    config.outer_cipher_config = OuterCipherConfig::AES256;
    // Не слабее 64 МиБ и 3 итераций. Версию Argon2 берём из значений keepass по умолчанию.
    if let KdfConfig::Argon2 { version, .. } = config.kdf_config {
        config.kdf_config = KdfConfig::Argon2id { iterations: 3, memory: 64 << 20, parallelism: 4, version };
    }
    db.config = config;
    let key = DatabaseKey::new().with_password(password);
    let mut out = Zeroizing::new(Vec::new());
    db.save(&mut *out, key.clone()).map_err(|_| Error::Invalid("не удалось записать базу KDBX".into()))?;
    // Запись в keepass-rs экспериментальная: читаем результат обратно.
    let copy = Database::parse(&out, key).map_err(|_| Error::Invalid("записанная база KDBX не читается".into()))?;
    let same = copy.num_entries() == db.num_entries()
        && db.iter_all_entries().all(|e| copy.entry(e.id()).is_some_and(|c| c.fields == e.fields));
    if !same {
        return Err(Error::Invalid("записанная база KDBX не совпала с исходной".into()));
    }
    Ok(out)
}

fn uses_icon(icon: Option<&arsenal_core::keepass::db::Icon>, id: arsenal_core::keepass::db::CustomIconId) -> bool {
    matches!(icon, Some(arsenal_core::keepass::db::Icon::Custom(i)) if *i == id)
}
