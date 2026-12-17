//! Слияние двух версий хранилища (Syncthing создаёт файлы *.sync-conflict-*).
//! Побеждает более новая запись, проигравшая версия остаётся в истории.

use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
};

use arsenal_core::{
    keepass::{
        Database,
        db::{Entry, EntryId, EntryRef, GroupId, Times, Value},
    },
    vault::Vault,
};
use serde::Serialize;
use uuid::Uuid;

use crate::error::Result;

#[derive(Debug, Serialize, PartialEq)]
pub struct Change {
    pub entry: Uuid,
    pub title: String,
    pub change: &'static str,
    pub fields: Vec<String>,
}

pub fn conflicts(vault: &Path) -> Result<Vec<PathBuf>> {
    let (Some(dir), Some(stem)) = (vault.parent(), vault.file_stem().and_then(|s| s.to_str())) else { return Ok(vec![]) };
    let prefix = format!("{stem}.sync-conflict-");
    let mut out: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "kdbx"))
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(&prefix)))
        .collect();
    out.sort();
    Ok(out)
}

fn diff(a: &EntryRef<'_>, b: &EntryRef<'_>) -> Vec<String> {
    let mut names: Vec<String> =
        a.fields.keys().chain(b.fields.keys()).filter(|k| a.fields.get(*k) != b.fields.get(*k)).cloned().collect();
    let files = |e: &EntryRef<'_>| -> HashMap<String, Vec<u8>> {
        e.attachments_named().map(|(n, x)| (n.to_owned(), x.data.get().clone())).collect()
    };
    let (fa, fb) = (files(a), files(b));
    names.extend(fa.keys().chain(fb.keys()).filter(|k| fa.get(*k) != fb.get(*k)).cloned());
    let tags = |e: &EntryRef<'_>| {
        let mut t = e.tags.clone();
        t.sort();
        t
    };
    if tags(a) != tags(b) {
        names.push("tags".into());
    }
    names.sort();
    names.dedup();
    names
}

fn title(e: &Entry) -> String {
    e.get_title().unwrap_or_default().to_owned()
}

pub fn preview(ours: &Database, theirs: &Database) -> Vec<Change> {
    let mut out = vec![];
    for t in theirs.iter_all_entries() {
        let id = t.id().uuid();
        match ours.entry(t.id()) {
            None => {
                let deleted = ours.deleted_objects.get(&id).copied().flatten();
                if deleted.is_none_or(|d| Some(d) < t.times.last_modification) {
                    out.push(Change { entry: id, title: title(&t), change: "added", fields: vec![] });
                }
            }
            Some(o) => {
                let fields = diff(&o, &t);
                if !fields.is_empty() {
                    let newer = t.times.last_modification > o.times.last_modification;
                    out.push(Change { entry: id, title: title(&t), change: if newer { "updated" } else { "conflict" }, fields });
                }
            }
        }
    }
    for o in ours.iter_all_entries() {
        let id = o.id();
        let gone = theirs.deleted_objects.get(&id.uuid()).copied().flatten();
        let in_trash = ours.recycle_bin().is_some_and(|b| b.id() == o.parent().id());
        if theirs.entry(id).is_none() && !in_trash && gone.is_some_and(|d| Some(d) > o.times.last_modification) {
            out.push(Change { entry: id.uuid(), title: title(&o), change: "removed", fields: vec![] });
        }
    }
    out
}

/// Содержимое записи без ссылок на вложения чужой базы.
struct Content {
    fields: HashMap<String, Value<String>>,
    tags: Vec<String>,
    times: Times,
    files: Option<Vec<(String, Value<Vec<u8>>)>>,
}

impl Content {
    fn of(e: &EntryRef<'_>) -> Self {
        let files = e.attachments_named().map(|(n, a)| (n.to_owned(), a.data.clone())).collect();
        Self { files: Some(files), ..Self::plain(e) }
    }
    fn plain(e: &Entry) -> Self {
        Self { fields: e.fields.clone(), tags: e.tags.clone(), times: e.times.clone(), files: None }
    }
    fn put(self, e: &mut arsenal_core::keepass::db::EntryMut<'_>) {
        e.fields = self.fields;
        e.tags = self.tags;
        e.times = self.times;
        if let Some(files) = self.files {
            let old: Vec<String> = e.as_ref().attachments_named().map(|(n, _)| n.to_owned()).collect();
            for n in old {
                e.remove_attachment_by_name(&n);
            }
            for (n, d) in files {
                e.add_attachment(n, d);
            }
        }
    }
}

pub fn merge(vault: &mut Vault, theirs: &Database) -> Result<usize> {
    let changes = preview(vault.database(), theirs);
    for c in &changes {
        let id = EntryId::from(c.entry);
        match c.change {
            "added" => {
                let t = theirs.entry(id).expect("запись есть в предпросмотре");
                let group = ensure_group(vault.database_mut(), theirs, t.parent().id());
                let mut g = vault.database_mut().group_mut(group).expect("группа создана");
                let mut e = g.add_entry_with_id(id).expect("запись отсутствовала");
                let history: Vec<&Entry> = t.history.iter().flat_map(|h| h.get_entries()).collect();
                for (i, h) in history.iter().rev().enumerate() {
                    if i == 0 {
                        Content::plain(h).put(&mut e);
                    } else {
                        e.edit_tracking(|x| Content::plain(h).put(&mut x.as_mut()));
                    }
                }
                if history.is_empty() {
                    Content::of(&t).put(&mut e);
                } else {
                    e.edit_tracking(|x| Content::of(&t).put(&mut x.as_mut()));
                }
            }
            "updated" | "conflict" => {
                let t = Content::of(&theirs.entry(id).expect("запись есть в предпросмотре"));
                let mut e = vault.database_mut().entry_mut(id).expect("запись есть");
                let ours = Content::of(&e.as_ref());
                e.edit_tracking(|x| t.put(&mut x.as_mut()));
                if c.change == "conflict" {
                    e.edit_tracking(|x| ours.put(&mut x.as_mut()));
                }
            }
            _ => vault.trash_entry(c.entry)?,
        }
    }
    Ok(changes.len())
}

/// Находит или создаёт ту же группу (по UUID) вместе с родителями.
fn ensure_group(ours: &mut Database, theirs: &Database, id: GroupId) -> GroupId {
    if ours.group(id).is_some() {
        return id;
    }
    let Some(g) = theirs.group(id) else { return ours.root().id() };
    let Some(parent) = g.parent().map(|p| p.id()) else { return ours.root().id() };
    let name = g.name.clone();
    let parent = ensure_group(ours, theirs, parent);
    let mut p = ours.group_mut(parent).expect("родитель создан");
    match p.add_group_with_id(id) {
        Ok(mut n) => {
            n.name = name;
            id
        }
        Err(_) => parent,
    }
}
