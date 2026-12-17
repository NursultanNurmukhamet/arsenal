//! Записи Arsenal поверх полей KDBX. Всё хранится в обычных полях,
//! поэтому база остаётся читаемой в KeePassXC.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};
use keepass::db::{EntryId, EntryRef, GroupId, GroupRef, Times, Value, fields};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    error::{Error, Result},
    vault::Vault,
};

pub const F_KIND: &str = "arsenal.type";
const F_FAVORITE: &str = "arsenal.favorite";
const F_COLOR: &str = "arsenal.color";
/// Префикс несекретных полей Arsenal (host, port, env, key, jump...).
pub const PREFIX: &str = "arsenal.";
/// Префикс переменных окружения.
pub const ENV_PREFIX: &str = "env.";
/// Приватный SSH-ключ в формате OpenSSH.
pub const S_PRIVATE_KEY: &str = "private_key";
pub const TRASH_DAYS: i64 = 30;
pub const SERVICE: [&str; 3] = [F_KIND, F_FAVORITE, F_COLOR];

/// Имя несекретного поля без служебной приставки, сколько бы раз она ни повторялась.
pub fn attr_name(name: &str) -> &str {
    let mut n = name.trim();
    while let Some(rest) = n.strip_prefix(PREFIX) {
        n = rest.trim();
    }
    n
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Server,
    SshKey,
    Password,
    Token,
    Env,
    Note,
    Certificate,
    Vpn,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Server => "server",
            Kind::SshKey => "ssh_key",
            Kind::Password => "password",
            Kind::Token => "token",
            Kind::Env => "env",
            Kind::Note => "note",
            Kind::Certificate => "certificate",
            Kind::Vpn => "vpn",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "server" => Kind::Server,
            "ssh_key" => Kind::SshKey,
            "password" => Kind::Password,
            "token" => Kind::Token,
            "env" => Kind::Env,
            "note" => Kind::Note,
            "certificate" => Kind::Certificate,
            "vpn" => Kind::Vpn,
            _ => return None,
        })
    }
}

/// Данные для списка и карточки. Значений секретов здесь нет, только их имена.
#[derive(Debug, Clone, Serialize)]
pub struct EntryView {
    pub id: Uuid,
    pub kind: Kind,
    pub title: String,
    pub username: String,
    pub url: String,
    /// Для защищённых заметок пусто: текст доступен как секрет `Notes`.
    pub notes: String,
    pub tags: Vec<String>,
    pub group: Uuid,
    pub favorite: bool,
    pub color: Option<String>,
    pub expires: Option<DateTime<Utc>>,
    pub attrs: BTreeMap<String, String>,
    pub secrets: Vec<String>,
    pub attachments: Vec<String>,
    pub created: Option<DateTime<Utc>>,
    pub modified: Option<DateTime<Utc>>,
    pub history: usize,
    pub trashed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupView {
    pub id: Uuid,
    pub parent: Option<Uuid>,
    pub name: String,
}

/// Изменение записи. `None` означает «не менять».
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EntryPatch {
    pub title: Option<String>,
    pub username: Option<String>,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub tags: Option<Vec<String>>,
    pub favorite: Option<bool>,
    pub color: Option<String>,
    /// `Some(None)` снимает срок действия.
    #[serde(deserialize_with = "double_option")]
    pub expires: Option<Option<DateTime<Utc>>>,
    /// Пустое значение удаляет поле.
    pub attrs: BTreeMap<String, String>,
    /// Пустое значение удаляет секрет.
    pub secrets: BTreeMap<String, Zeroizing<String>>,
}

fn double_option<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<Option<DateTime<Utc>>>, D::Error> {
    Option::deserialize(d).map(Some)
}

const STANDARD: [&str; 5] = [fields::TITLE, fields::USERNAME, fields::PASSWORD, fields::URL, fields::NOTES];

/// KeePassXC сортирует теги и разделяет их запятой или точкой с запятой; храним так же.
fn normal_tags(tags: &[String]) -> Vec<String> {
    let mut out: Vec<String> =
        tags.iter().flat_map(|t| t.split([',', ';'])).map(|t| t.trim().to_owned()).filter(|t| !t.is_empty()).collect();
    out.sort();
    out.dedup();
    out
}

fn utc(t: Option<chrono::NaiveDateTime>) -> Option<DateTime<Utc>> {
    t.map(|t| t.and_utc())
}

pub fn kind_of(e: &keepass::db::Entry) -> Kind {
    e.get(F_KIND).and_then(Kind::parse).unwrap_or(Kind::Password)
}

pub fn view(e: &EntryRef<'_>, trashed: bool) -> EntryView {
    let kind = kind_of(e);
    let text = |k: &str| e.fields.get(k).filter(|v| !v.is_protected()).map(|v| v.get().clone()).unwrap_or_default();
    let mut attrs = BTreeMap::new();
    let mut secrets = Vec::new();
    for (name, value) in &e.fields {
        if value.get().is_empty() || SERVICE.contains(&name.as_str()) {
            continue;
        }
        let secret_note = kind == Kind::Note && name == fields::NOTES;
        if value.is_protected() || name == fields::PASSWORD || secret_note {
            secrets.push(name.clone());
        } else if let Some(own) = name.strip_prefix(PREFIX) {
            attrs.insert(own.to_owned(), value.get().clone());
        } else if !STANDARD.contains(&name.as_str()) {
            // Поле Arsenal важнее чужого с тем же именем, порядок обхода на результат не влияет.
            attrs.entry(name.clone()).or_insert_with(|| text(&format!("{PREFIX}{name}")));
            if attrs[name].is_empty() {
                attrs.insert(name.clone(), value.get().clone());
            }
        }
    }
    secrets.sort();
    let mut attachments: Vec<String> = e.attachments_named().map(|(n, _)| n.to_owned()).collect();
    attachments.sort();
    EntryView {
        id: e.id().uuid(),
        kind,
        title: text(fields::TITLE),
        username: text(fields::USERNAME),
        url: text(fields::URL),
        notes: if kind == Kind::Note { String::new() } else { text(fields::NOTES) },
        tags: normal_tags(&e.tags),
        group: e.parent().id().uuid(),
        favorite: e.get(F_FAVORITE) == Some("1"),
        color: e.get(F_COLOR).map(str::to_owned),
        expires: (e.times.expires == Some(true)).then(|| e.times.expiry.and_utc()),
        attrs,
        secrets,
        attachments,
        created: utc(e.times.creation),
        modified: utc(e.times.last_modification),
        history: e.history.as_ref().map_or(0, |h| h.get_entries().len()),
        trashed,
    }
}

fn in_group(g: GroupRef<'_>, target: Option<GroupId>) -> bool {
    let Some(target) = target else { return false };
    let db = g.database();
    let mut id = Some(g.id());
    while let Some(current) = id {
        if current == target {
            return true;
        }
        id = db.group(current).and_then(|g| g.parent().map(|p| p.id()));
    }
    false
}

impl Vault {
    fn trash_id(&self) -> Option<GroupId> {
        self.db.recycle_bin().map(|g| g.id())
    }

    pub fn entries(&self) -> Vec<EntryView> {
        let trash = self.trash_id();
        let mut out: Vec<_> = self.db.iter_all_entries().map(|e| view(&e, in_group(e.parent(), trash))).collect();
        out.sort_by_cached_key(|e| (e.title.to_lowercase(), e.id));
        out
    }

    pub fn entry(&self, id: Uuid) -> Result<EntryView> {
        let e = self.db.entry(EntryId::from(id)).ok_or(Error::NotFound)?;
        Ok(view(&e, in_group(e.parent(), self.trash_id())))
    }

    pub fn groups(&self) -> Vec<GroupView> {
        let trash = self.trash_id();
        let mut out: Vec<_> = self
            .db
            .iter_all_groups()
            .filter(|g| Some(g.id()) != trash)
            .map(|g| GroupView { id: g.id().uuid(), parent: g.parent().map(|p| p.id().uuid()), name: g.name.clone() })
            .collect();
        out.sort_by_cached_key(|g| (g.parent.is_some(), g.name.to_lowercase()));
        out
    }

    pub fn secret(&self, id: Uuid, name: &str) -> Result<Zeroizing<String>> {
        let e = self.db.entry(EntryId::from(id)).ok_or(Error::NotFound)?;
        e.get(name).map(|v| Zeroizing::new(v.to_owned())).ok_or(Error::NotFound)
    }

    pub fn add_entry(&mut self, kind: Kind, group: Option<Uuid>, patch: &EntryPatch) -> Result<Uuid> {
        check(kind, patch)?;
        let gid = group.map_or_else(|| self.db.root().id(), GroupId::from);
        let mut g = self.db.group_mut(gid).ok_or(Error::NotFound)?;
        let mut e = g.add_entry();
        e.set_unprotected(F_KIND, kind.as_str());
        apply(&mut e, patch);
        Ok(e.id().uuid())
    }

    /// Прежнее состояние записи попадает в историю.
    pub fn update_entry(&mut self, id: Uuid, patch: &EntryPatch) -> Result<()> {
        let mut e = self.db.entry_mut(EntryId::from(id)).ok_or(Error::NotFound)?;
        check(kind_of(&e), patch)?;
        e.edit_tracking(|t| {
            apply(&mut t.as_mut(), patch);
            t.times.last_modification = Some(Times::now());
        });
        Ok(())
    }

    /// Возвращает запись к версии из истории (0 — самая новая). Текущая версия тоже сохраняется.
    pub fn restore_version(&mut self, id: Uuid, index: usize) -> Result<()> {
        let mut e = self.db.entry_mut(EntryId::from(id)).ok_or(Error::NotFound)?;
        let (old, files) = {
            let now = e.as_ref();
            let old = now.historical(index).ok_or(Error::NotFound)?;
            let files: Vec<(String, Value<Vec<u8>>)> =
                old.attachments_named().map(|(n, a)| (n.to_owned(), a.data.clone())).collect();
            ((*old).clone(), files)
        };
        e.edit_tracking(|t| {
            t.fields = old.fields.clone();
            t.tags = old.tags.clone();
            t.times.expires = old.times.expires;
            t.times.expiry = old.times.expiry;
            let mut e = t.as_mut();
            let now: Vec<String> = e.as_ref().attachments_named().map(|(n, _)| n.to_owned()).collect();
            for name in now {
                e.remove_attachment_by_name(&name);
            }
            for (name, data) in files {
                e.add_attachment(name, data);
            }
            t.times.last_modification = Some(Times::now());
        });
        Ok(())
    }

    pub fn add_group(&mut self, parent: Option<Uuid>, name: &str) -> Result<Uuid> {
        if name.trim().is_empty() {
            return Err(Error::Invalid("пустое имя группы".into()));
        }
        let gid = parent.map_or_else(|| self.db.root().id(), GroupId::from);
        let mut parent = self.db.group_mut(gid).ok_or(Error::NotFound)?;
        let mut g = parent.add_group();
        g.name = name.trim().to_owned();
        Ok(g.id().uuid())
    }

    pub fn rename_group(&mut self, id: Uuid, name: &str) -> Result<()> {
        if name.trim().is_empty() {
            return Err(Error::Invalid("пустое имя группы".into()));
        }
        let mut g = self.db.group_mut(GroupId::from(id)).ok_or(Error::NotFound)?;
        g.name = name.trim().to_owned();
        g.times.last_modification = Some(Times::now());
        Ok(())
    }

    /// Удаляет только пустую группу, чтобы вместе с ней не исчезли записи.
    pub fn delete_group(&mut self, id: Uuid) -> Result<()> {
        let gid = GroupId::from(id);
        if self.db.root().id() == gid || self.trash_id() == Some(gid) {
            return Err(Error::Invalid("эту группу нельзя удалить".into()));
        }
        let mut g = self.db.group_mut(gid).ok_or(Error::NotFound)?;
        if g.entry_ids().next().is_some() || g.group_ids().next().is_some() {
            return Err(Error::Invalid("в группе есть записи или вложенные группы".into()));
        }
        g.track_changes().remove().map_err(|e| Error::Invalid(e.to_string()))
    }

    /// Переносит группу (проект) вместе с содержимым. Корзину и корень не трогает, циклы запрещены.
    pub fn move_group(&mut self, id: Uuid, parent: Option<Uuid>) -> Result<()> {
        let gid = GroupId::from(id);
        let target = parent.map_or_else(|| self.db.root().id(), GroupId::from);
        if self.trash_id() == Some(gid) || self.trash_id() == Some(target) {
            return Err(Error::Invalid("корзину нельзя переносить".into()));
        }
        if self.db.group(target).is_none() {
            return Err(Error::NotFound);
        }
        let mut up = Some(target);
        while let Some(current) = up {
            if current == gid {
                return Err(Error::Invalid("группу нельзя перенести внутрь неё самой".into()));
            }
            up = self.db.group(current).and_then(|g| g.parent().map(|p| p.id()));
        }
        let mut g = self.db.group_mut(gid).ok_or(Error::NotFound)?;
        g.move_to(target).map_err(|_| Error::Invalid("эту группу нельзя перенести".into()))?;
        g.times.location_changed = Some(Times::now());
        Ok(())
    }

    pub fn move_entry(&mut self, id: Uuid, group: Uuid) -> Result<()> {
        let mut e = self.db.entry_mut(EntryId::from(id)).ok_or(Error::NotFound)?;
        e.move_to(GroupId::from(group)).map_err(|_| Error::NotFound)?;
        e.times.location_changed = Some(Times::now());
        Ok(())
    }

    pub fn trash_entry(&mut self, id: Uuid) -> Result<()> {
        if self.db.entry(EntryId::from(id)).is_none() {
            return Err(Error::NotFound);
        }
        let bin = match self.trash_id() {
            Some(g) => g,
            None => {
                let mut root = self.db.root_mut();
                let mut g = root.add_group();
                g.name = "Корзина".into();
                g.set_icon_builtin(43);
                g.enable_searching = Some(false);
                let gid = g.id();
                self.db.meta.recyclebin_enabled = Some(true);
                self.db.meta.recyclebin_uuid = Some(gid.uuid());
                self.db.meta.recyclebin_changed = Some(Times::now());
                gid
            }
        };
        self.move_entry(id, bin.uuid())
    }

    pub fn restore_entry(&mut self, id: Uuid) -> Result<()> {
        let root = self.db.root().id().uuid();
        let target = self.db.entry(EntryId::from(id)).ok_or(Error::NotFound)?.previous_parent().map_or(root, |g| g.id().uuid());
        self.move_entry(id, target)
    }

    /// Окончательно удаляет записи, пролежавшие в корзине дольше 30 дней.
    pub fn purge_trash(&mut self, now: DateTime<Utc>) -> usize {
        let trash = self.trash_id();
        let limit = now - Duration::days(TRASH_DAYS);
        let old: Vec<EntryId> = self
            .db
            .iter_all_entries()
            .filter(|e| in_group(e.parent(), trash))
            .filter(|e| utc(e.times.location_changed).is_some_and(|t| t < limit))
            .map(|e| e.id())
            .collect();
        for id in &old {
            if let Some(mut e) = self.db.entry_mut(*id) {
                e.track_changes().remove();
            }
        }
        old.len()
    }

    pub fn delete_forever(&mut self, id: Uuid) -> Result<()> {
        if !self.entry(id)?.trashed {
            return Err(Error::Invalid("сначала переместите запись в корзину".into()));
        }
        let mut e = self.db.entry_mut(EntryId::from(id)).ok_or(Error::NotFound)?;
        e.track_changes().remove();
        Ok(())
    }
}

fn check(kind: Kind, p: &EntryPatch) -> Result<()> {
    for name in p.attrs.keys().chain(p.secrets.keys()) {
        if name.trim().is_empty() || SERVICE.contains(&name.as_str()) {
            return Err(Error::Invalid(format!("недопустимое имя поля: {name}")));
        }
    }
    let taken = p.attrs.keys().find(|n| attr_name(n).is_empty() || STANDARD.contains(&attr_name(n)));
    if let Some(name) = taken.or_else(|| p.secrets.keys().find(|n| n.starts_with(PREFIX))) {
        return Err(Error::Invalid(format!("имя поля занято: {name}")));
    }
    // Секрет 2FA не проверяется: импорт из других менеджеров приносит и короткие, и нестандартные секреты.
    // Интерфейс проверяет новый секрет до сохранения, а неразборчивый показывает как ошибку кода.
    if kind == Kind::Server {
        let port = p.attrs.get("port").map(String::as_str).unwrap_or("");
        if !port.is_empty() && !port.parse::<u16>().is_ok_and(|p| p > 0) {
            return Err(Error::Invalid("порт должен быть от 1 до 65535".into()));
        }
        // Хост и имя попадают в командную строку ssh: ведущий дефис стал бы опцией.
        let host = p.attrs.get("host").map(String::as_str).unwrap_or("");
        for v in [host, p.username.as_deref().unwrap_or("")] {
            if !is_safe_ssh_word(v) {
                return Err(Error::Invalid(format!("недопустимое имя хоста или пользователя: {v}")));
            }
        }
    }
    Ok(())
}

/// Допустимы символы имён хостов, IPv6 и учётных записей. Пустая строка разрешена.
pub fn is_safe_ssh_word(v: &str) -> bool {
    !v.starts_with('-')
        && v.chars().all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']' | '@' | '%' | '\\'))
}

fn apply(e: &mut keepass::db::EntryMut<'_>, p: &EntryPatch) {
    let std = [(fields::TITLE, &p.title), (fields::USERNAME, &p.username), (fields::URL, &p.url), (fields::NOTES, &p.notes)];
    for (name, value) in std {
        if let Some(v) = value {
            e.set_unprotected(name, v.clone());
        }
    }
    if let Some(tags) = &p.tags {
        e.tags = normal_tags(tags);
    }
    if let Some(f) = p.favorite {
        set_or_remove(e, F_FAVORITE, if f { "1" } else { "" });
    }
    if let Some(c) = &p.color {
        set_or_remove(e, F_COLOR, c);
    }
    if let Some(exp) = &p.expires {
        e.times.expires = Some(exp.is_some());
        if let Some(t) = exp {
            e.times.expiry = t.naive_utc();
        }
    }
    for (name, value) in &p.attrs {
        set_or_remove(e, &attr_field(e, name), value);
    }
    for (name, value) in &p.secrets {
        if value.is_empty() {
            e.fields.remove(name);
        } else {
            e.fields.insert(name.clone(), Value::protected(value.as_str()));
        }
    }
}

/// Под каким именем поле лежит в базе.
fn attr_field(e: &keepass::db::Entry, name: &str) -> String {
    let exact = format!("{PREFIX}{name}");
    let base = attr_name(name);
    let own = format!("{PREFIX}{base}");
    if e.fields.contains_key(&exact) {
        exact
    } else if e.fields.contains_key(&own) && !SERVICE.contains(&own.as_str()) {
        own
    } else if e.fields.get(base).is_some_and(|v| !v.is_protected()) || SERVICE.contains(&own.as_str()) {
        // Существующее чужое поле (из KeePassXC) меняем под его собственным именем. Секрет с тем же именем не трогаем.
        base.to_owned()
    } else {
        own
    }
}

fn set_or_remove(e: &mut keepass::db::EntryMut<'_>, key: &str, value: &str) {
    if value.is_empty() {
        e.fields.remove(key);
    } else {
        e.set_unprotected(key, value);
    }
}
