//! Методы записей, групп, генерации и ключей.

use std::{
    collections::{BTreeMap, VecDeque},
    path::PathBuf,
    sync::Mutex,
    time::{Duration, Instant},
};

use arsenal_core::{
    generate::{self, PasswordOptions},
    keepass::db::{EntryId, EntryRef, Value as Field},
    model::{self, EntryPatch, EntryView, Kind, S_PRIVATE_KEY},
    sshkey::{self, KeyAlgorithm},
    totp::{self, Totp},
    vault::write_file_atomic,
};
use serde::Deserialize;
use serde_json::{Value, json};
use ssh_key::PrivateKey;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    app::{App, Caller, Id, Open, Ref, args, entry_event, resolve, unknown},
    browser,
    error::{ApiError, Result},
    health, vpn,
};

const MAX_ATTACHMENT: u64 = 20 * 1024 * 1024;

pub(crate) fn view(open: &Open, e: EntryView) -> Result<Value> {
    let used = open.state.usage.get(&e.id);
    let mut v = serde_json::to_value(&e)?;
    v["uses"] = json!(used.map_or(0, |u| u.0));
    v["last_used"] = json!(used.map(|u| u.1));
    Ok(v)
}

impl App {
    pub(crate) fn call_entries(&self, caller: Caller, method: &str, params: Value) -> Result<Value> {
        match method {
            "entries.list" => {
                let mut g = self.lock();
                let o = g.open()?;
                let list = o.vault.entries().into_iter().map(|e| view(o, e)).collect::<Result<Vec<_>>>()?;
                Ok(json!(list))
            }
            "entries.get" => {
                let mut g = self.lock();
                let o = g.open()?;
                let e = resolve(&o.vault, &args(params)?)?;
                view(o, e)
            }
            "entries.secret" => {
                #[derive(Deserialize)]
                struct P {
                    #[serde(flatten)]
                    entry: Ref,
                    field: String,
                }
                let p: P = args(params)?;
                let mut g = self.lock();
                let o = g.open()?;
                let e = resolve(&o.vault, &p.entry)?;
                let value = o.vault.secret(e.id, &p.field)?;
                o.touch(e.id);
                // Секрет отдаётся только после записи в журнал.
                self.log(&mut g, entry_event(caller, "read_secret", &e, p.field))?;
                Ok(json!({ "value": value.as_str() }))
            }
            "entries.copy" => self.copy(caller, params),
            // Конфиг VPN в файл: для импорта в клиент WireGuard или OpenVPN.
            "vpn.export" => {
                #[derive(Deserialize)]
                struct P {
                    id: Uuid,
                    path: PathBuf,
                }
                let p: P = args(params)?;
                let mut g = self.lock();
                let o = g.open()?;
                let e = o.vault.entry(p.id)?;
                let config = o.vault.secret(p.id, vpn::CONFIG)?;
                write_file_atomic(&p.path, config.as_bytes())?;
                o.touch(e.id);
                self.log(&mut g, entry_event(caller, "export_vpn", &e, p.path.display().to_string()))?;
                Ok(Value::Null)
            }
            // QR-код конфига WireGuard для приложения на телефоне.
            "vpn.qr" => {
                let p: Id = args(params)?;
                let mut g = self.lock();
                let o = g.open()?;
                let e = o.vault.entry(p.id)?;
                let config = o.vault.secret(p.id, vpn::CONFIG)?;
                let code = qrcode::QrCode::new(config.as_bytes())
                    .map_err(|_| ApiError::invalid("конфиг слишком большой для QR-кода"))?;
                let svg = code.render::<qrcode::render::svg::Color>().min_dimensions(280, 280).build();
                o.touch(e.id);
                self.log(&mut g, entry_event(caller, "read_secret", &e, "config (QR)"))?;
                Ok(json!({ "svg": svg }))
            }
            "vpn.suggest_name" => {
                let p: Id = args(params)?;
                let e = self.lock().open()?.vault.entry(p.id)?;
                Ok(json!({ "name": vpn::file_name(&e.title, e.attrs.get("vpn_type").map_or("", String::as_str)) }))
            }
            "entries.history" => self.history(params),
            "entries.compare" => self.compare(params),
            "entries.save_attachment" => {
                #[derive(Deserialize)]
                struct P {
                    id: Uuid,
                    name: String,
                    path: PathBuf,
                }
                let p: P = args(params)?;
                let mut g = self.lock();
                let o = g.open()?;
                let view = o.vault.entry(p.id)?;
                let e = o.vault.database().entry(EntryId::from(p.id)).ok_or_else(ApiError::not_found)?;
                let a = e.attachment_by_name(&p.name).ok_or_else(ApiError::not_found)?;
                write_file_atomic(&p.path, a.data.get())?;
                self.log(&mut g, entry_event(caller, "save_attachment", &view, p.name))?;
                Ok(Value::Null)
            }
            "groups.list" => Ok(serde_json::to_value(self.lock().open()?.vault.groups())?),
            "groups.move" => {
                #[derive(Deserialize)]
                struct P {
                    id: Uuid,
                    parent: Option<Uuid>,
                }
                let p: P = args(params)?;
                let mut g = self.lock();
                let o = g.open()?;
                o.mutate(|v| Ok(v.move_group(p.id, p.parent)?))?;
                let list = serde_json::to_value(o.vault.groups())?;
                self.emit("entries");
                Ok(list)
            }
            "groups.create" | "groups.rename" | "groups.delete" => {
                #[derive(Deserialize)]
                struct P {
                    id: Option<Uuid>,
                    parent: Option<Uuid>,
                    name: Option<String>,
                }
                let p: P = args(params)?;
                let mut g = self.lock();
                let o = g.open()?;
                o.mutate(|v| match (method, p.id, p.name.as_deref()) {
                    ("groups.create", _, Some(n)) => Ok(v.add_group(p.parent, n).map(drop)?),
                    ("groups.rename", Some(id), Some(n)) => Ok(v.rename_group(id, n)?),
                    ("groups.delete", Some(id), _) => Ok(v.delete_group(id)?),
                    _ => Err(ApiError::invalid("не хватает параметров группы")),
                })?;
                let list = serde_json::to_value(o.vault.groups())?;
                self.emit("entries");
                Ok(list)
            }
            "entries.delete" => {
                let p: Id = args(params)?;
                let mut g = self.lock();
                let o = g.open()?;
                let e = o.vault.entry(p.id)?;
                o.mutate(|v| Ok(v.delete_forever(p.id)?))?;
                self.log(&mut g, entry_event(caller, "delete", &e, ""))?;
                self.emit("entries");
                Ok(Value::Null)
            }
            _ => self.change_entry(caller, method, params),
        }
    }

    /// Методы расширения браузера. Проверка адреса здесь, в ядре: расширению верить нельзя.
    pub(crate) fn call_browser(&self, caller: Caller, method: &str, params: Value) -> Result<Value> {
        let has = |e: &EntryView, name: &str| e.secrets.iter().any(|s| s == name);
        match method {
            "browser.status" => {
                let mut g = self.lock();
                let state = self.status(&mut g)["state"].clone();
                Ok(json!({ "state": state }))
            }
            "browser.show" => {
                self.host.show();
                Ok(Value::Null)
            }
            "browser.logins" => {
                #[derive(Deserialize)]
                struct P {
                    url: String,
                }
                let p: P = args(params)?;
                let mut g = self.lock();
                let o = g.open()?;
                let list: Vec<Value> = o
                    .vault
                    .entries()
                    .into_iter()
                    .filter(|e| !e.trashed && browser::entry_matches(e, &p.url) && (has(e, "Password") || has(e, totp::FIELD)))
                    .map(|e| {
                        json!({
                            "id": e.id,
                            "title": e.title,
                            "username": e.username,
                            "password": has(&e, "Password"),
                            "totp": has(&e, totp::FIELD),
                        })
                    })
                    .collect();
                Ok(json!(list))
            }
            "browser.fill" => {
                #[derive(Deserialize)]
                struct P {
                    id: Uuid,
                    url: String,
                }
                let p: P = args(params)?;
                let mut g = self.lock();
                let o = g.open()?;
                let e = o.vault.entry(p.id)?;
                if e.trashed || !browser::entry_matches(&e, &p.url) {
                    return Err(ApiError::denied("адрес страницы не совпадает с адресом записи"));
                }
                let password = has(&e, "Password").then(|| o.vault.secret(e.id, "Password")).transpose()?;
                let code = match has(&e, totp::FIELD) {
                    true => {
                        Some(Totp::parse(&o.vault.secret(e.id, totp::FIELD)?).map_err(|x| ApiError::invalid(x.0))?.now().code)
                    }
                    false => None,
                };
                o.touch(e.id);
                let host = browser::title_for(&p.url);
                self.log(&mut g, entry_event(caller, "browser_fill", &e, host))?;
                Ok(json!({ "username": e.username, "password": password.as_deref().map(String::as_str), "totp": code }))
            }
            // Код 2FA в буфер обмена приложения: он очистится сам, как пароль.
            "browser.copy_totp" => {
                #[derive(Deserialize)]
                struct P {
                    id: Uuid,
                    url: String,
                }
                let p: P = args(params)?;
                let mut g = self.lock();
                let seconds = g.store.local.settings.clipboard_seconds;
                let o = g.open()?;
                let e = o.vault.entry(p.id)?;
                if e.trashed || !browser::entry_matches(&e, &p.url) {
                    return Err(ApiError::denied("адрес страницы не совпадает с адресом записи"));
                }
                let code = Totp::parse(&o.vault.secret(e.id, totp::FIELD)?).map_err(|x| ApiError::invalid(x.0))?.now();
                self.host.copy_secret(&code.code, seconds)?;
                o.touch(e.id);
                self.log(&mut g, entry_event(caller, "browser_totp", &e, browser::title_for(&p.url)))?;
                Ok(json!({ "clears_in": seconds, "remaining": code.remaining }))
            }
            "browser.save" => {
                #[derive(Deserialize)]
                struct P {
                    url: String,
                    #[serde(default)]
                    username: String,
                    password: Zeroizing<String>,
                    title: Option<String>,
                    /// Только узнать, что произойдёт: `same`, `updated` или `created`. Ничего не записывается.
                    #[serde(default)]
                    dry_run: bool,
                }
                let p: P = args(params)?;
                if p.password.is_empty() {
                    return Err(ApiError::invalid("пустой пароль"));
                }
                let url = browser::url_for(&p.url);
                if url.is_empty() || !p.url.trim_start().to_ascii_lowercase().starts_with("http") {
                    return Err(ApiError::invalid("сохранять можно только пароли сайтов http и https"));
                }
                let mut g = self.lock();
                let o = g.open()?;
                // Проверка «тот же ли пароль» отвечает да или нет, поэтому ею можно перебирать пароль.
                // Число проверок ограничено, а сравнивается только запись именно этого хоста.
                if p.dry_run && !save_probe_allowed() {
                    return Err(ApiError::denied("слишком много проверок пароля, подождите минуту"));
                }
                // Запись домена выше (`*.example.com`) страница поддомена не перезаписывает: создаётся новая.
                let same = o.vault.entries().into_iter().find(|e| {
                    !e.trashed
                        && e.kind == Kind::Password
                        && e.username == p.username
                        && browser::entry_matches_exactly(e, &p.url)
                });
                let (id, status) = match same {
                    Some(e)
                        if has(&e, "Password")
                            && bool::from(o.vault.secret(e.id, "Password")?.as_bytes().ct_eq(p.password.as_bytes())) =>
                    {
                        return Ok(json!({ "id": e.id, "status": "same" }));
                    }
                    Some(e) if p.dry_run => return Ok(json!({ "id": e.id, "status": "updated", "title": e.title })),
                    None if p.dry_run => {
                        return Ok(json!({ "id": null, "status": "created", "title": browser::title_for(&p.url) }));
                    }
                    Some(e) => {
                        let mut patch = EntryPatch::default();
                        patch.secrets.insert("Password".into(), p.password);
                        o.mutate(|v| Ok(v.update_entry(e.id, &patch)?))?;
                        (e.id, "updated")
                    }
                    None => {
                        let mut patch = EntryPatch {
                            title: Some(p.title.filter(|t| !t.trim().is_empty()).unwrap_or_else(|| browser::title_for(&p.url))),
                            username: Some(p.username),
                            url: Some(url),
                            ..Default::default()
                        };
                        patch.secrets.insert("Password".into(), p.password);
                        (o.mutate(|v| Ok(v.add_entry(Kind::Password, None, &patch)?))?, "created")
                    }
                };
                let e = o.vault.entry(id)?;
                self.log(&mut g, entry_event(caller, "browser_save", &e, status))?;
                self.emit("entries");
                Ok(json!({ "id": id, "status": status }))
            }
            _ => Err(unknown(method)),
        }
    }

    fn copy(&self, caller: Caller, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            id: Uuid,
            field: String,
        }
        let p: P = args(params)?;
        let mut g = self.lock();
        let seconds = g.store.local.settings.clipboard_seconds;
        let o = g.open()?;
        let e = o.vault.entry(p.id)?;
        let plain = match p.field.as_str() {
            "title" => Some(&e.title),
            "username" => Some(&e.username),
            "url" => Some(&e.url),
            "notes" => Some(&e.notes),
            f => e.attrs.get(f),
        };
        let secret = plain.is_none();
        let value = match plain {
            Some(v) => Zeroizing::new(v.clone()),
            None => o.vault.secret(p.id, &p.field)?,
        };
        self.host.copy_secret(&value, seconds)?;
        o.touch(p.id);
        if secret {
            self.log(&mut g, entry_event(caller, "copy_secret", &e, p.field))?;
        }
        Ok(json!({ "clears_in": seconds }))
    }

    /// Какие поля изменились в каждой версии. Значения не передаются.
    fn history(&self, params: Value) -> Result<Value> {
        let p: Id = args(params)?;
        let mut g = self.lock();
        let e = g.open()?.vault.database().entry(EntryId::from(p.id)).ok_or_else(ApiError::not_found)?;
        let versions = e.history.as_ref().map_or(&[][..], |h| h.get_entries());
        let mut newer = &e.fields;
        let mut out = vec![];
        for (index, v) in versions.iter().enumerate() {
            let names = newer.keys().chain(v.fields.keys());
            let mut changed: Vec<&str> = names.filter(|k| newer.get(*k) != v.fields.get(*k)).map(String::as_str).collect();
            changed.sort_unstable();
            changed.dedup();
            let files =
                |r: &EntryRef<'_>| -> Vec<_> { r.attachments_named().map(|(n, a)| (n.to_owned(), a.data.clone())).collect() };
            let a = if index == 0 { files(&e) } else { e.historical(index - 1).map(|r| files(&r)).unwrap_or_default() };
            let b = e.historical(index).map(|r| files(&r)).unwrap_or_default();
            let names: Vec<String> =
                a.iter().chain(&b).filter(|f| !a.contains(f) || !b.contains(f)).map(|f| f.0.clone()).collect();
            changed.extend(names.iter().map(String::as_str));
            changed.sort_unstable();
            changed.dedup();
            let modified = v.times.last_modification.map(|t| t.and_utc());
            out.push(json!({ "index": index, "modified": modified, "changed": changed }));
            newer = &v.fields;
        }
        Ok(json!(out))
    }

    /// Чем версия `index` отличается от текущей записи. Значения секретов не отдаются, только факт изменения.
    fn compare(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            id: Uuid,
            index: usize,
        }
        let p: P = args(params)?;
        let mut g = self.lock();
        let e = g.open()?.vault.database().entry(EntryId::from(p.id)).ok_or_else(ApiError::not_found)?;
        let old = e.historical(p.index).ok_or_else(ApiError::not_found)?;
        let kind = model::kind_of(&e);
        let mut names: Vec<&String> = e.fields.keys().chain(old.fields.keys()).collect();
        names.sort_unstable();
        names.dedup();
        let mut out = vec![];
        for name in names {
            if model::SERVICE.contains(&name.as_str()) {
                continue;
            }
            let (before, after) = (old.fields.get(name), e.fields.get(name));
            let text = |v: Option<&Field<String>>| v.map(|v| v.get().clone()).unwrap_or_default();
            if text(before) == text(after) {
                continue;
            }
            let secret = before.or(after).is_some_and(|v| v.is_protected())
                || name == "Password"
                || (kind == Kind::Note && name == "Notes");
            let shown = |v: Option<&Field<String>>| (!secret).then(|| text(v));
            out.push(json!({
                "field": model::attr_name(name),
                "secret": secret,
                "before": shown(before),
                "after": shown(after),
                "added": text(before).is_empty(),
                "removed": text(after).is_empty(),
            }));
        }
        if old.tags != e.tags {
            let tags = |t: &Vec<String>| t.join(", ");
            out.push(json!({ "field": "tags", "secret": false, "before": tags(&old.tags), "after": tags(&e.tags), "added": old.tags.is_empty(), "removed": e.tags.is_empty() }));
        }
        let files = |r: &EntryRef<'_>| -> Vec<(String, Vec<u8>)> {
            r.attachments_named().map(|(n, a)| (n.to_owned(), a.data.get().clone())).collect()
        };
        let (a, b) = (files(&old), files(&e));
        for (name, data) in &a {
            match b.iter().find(|f| &f.0 == name) {
                None => out.push(json!({ "field": name, "file": true, "secret": false, "added": false, "removed": true })),
                Some(f) if &f.1 != data => {
                    out.push(json!({ "field": name, "file": true, "secret": false, "added": false, "removed": false }))
                }
                _ => {}
            }
        }
        for (name, _) in b.iter().filter(|f| !a.iter().any(|x| x.0 == f.0)) {
            out.push(json!({ "field": name, "file": true, "secret": false, "added": true, "removed": false }));
        }
        Ok(json!(out))
    }

    fn change_entry(&self, caller: Caller, method: &str, params: Value) -> Result<Value> {
        let mut g = self.lock();
        let o = g.open()?;
        let (id, action) = match method {
            "entries.create" => {
                #[derive(Deserialize)]
                struct P {
                    kind: Kind,
                    group: Option<Uuid>,
                    #[serde(default)]
                    patch: EntryPatch,
                }
                let p: P = args(params)?;
                check_private_key(&p.patch)?;
                check_totp(&p.patch)?;
                (o.mutate(|v| Ok(v.add_entry(p.kind, p.group, &p.patch)?))?, "create")
            }
            // Новая запись VPN из файла: конфиг сразу уходит в защищённое поле и в интерфейс не попадает.
            "vpn.import" => {
                #[derive(Deserialize)]
                struct P {
                    path: PathBuf,
                    group: Option<Uuid>,
                    #[serde(default)]
                    patch: EntryPatch,
                }
                let mut p: P = args(params)?;
                let (text, parsed) = vpn::read(&p.path)?;
                if p.patch.title.as_deref().is_none_or(|t| t.trim().is_empty()) {
                    p.patch.title = Some(p.path.file_stem().unwrap_or_default().to_string_lossy().into_owned());
                }
                p.patch.attrs.entry("vpn_type".into()).or_insert_with(|| parsed.kind.into());
                if !parsed.server.is_empty() {
                    p.patch.attrs.entry("server".into()).or_insert(parsed.server);
                }
                p.patch.secrets.insert(vpn::CONFIG.into(), text);
                (o.mutate(|v| Ok(v.add_entry(Kind::Vpn, p.group, &p.patch)?))?, "create")
            }
            // Новый конфиг из файла для существующей записи; прежний остаётся в истории версий.
            "vpn.replace" => {
                #[derive(Deserialize)]
                struct P {
                    id: Uuid,
                    path: PathBuf,
                }
                let p: P = args(params)?;
                if o.vault.entry(p.id)?.kind != Kind::Vpn {
                    return Err(ApiError::invalid("это не запись VPN"));
                }
                let (text, parsed) = vpn::read(&p.path)?;
                let mut patch = EntryPatch::default();
                patch.attrs.insert("vpn_type".into(), parsed.kind.into());
                if !parsed.server.is_empty() {
                    patch.attrs.insert("server".into(), parsed.server);
                }
                patch.secrets.insert(vpn::CONFIG.into(), text);
                o.mutate(|v| Ok(v.update_entry(p.id, &patch)?))?;
                (p.id, "update")
            }
            "entries.update" => {
                #[derive(Deserialize)]
                struct P {
                    id: Uuid,
                    patch: EntryPatch,
                }
                let p: P = args(params)?;
                check_private_key(&p.patch)?;
                check_totp(&p.patch)?;
                o.mutate(|v| Ok(v.update_entry(p.id, &p.patch)?))?;
                (p.id, "update")
            }
            "entries.restore_version" => {
                #[derive(Deserialize)]
                struct P {
                    id: Uuid,
                    index: usize,
                }
                let p: P = args(params)?;
                o.mutate(|v| Ok(v.restore_version(p.id, p.index)?))?;
                (p.id, "restore_version")
            }
            "entries.trash" => {
                let p: Id = args(params)?;
                o.mutate(|v| Ok(v.trash_entry(p.id)?))?;
                self.ssh_agent.ring.remove(p.id);
                (p.id, "trash")
            }
            "entries.restore" => {
                let p: Id = args(params)?;
                o.mutate(|v| Ok(v.restore_entry(p.id)?))?;
                (p.id, "restore")
            }
            "entries.move" => {
                #[derive(Deserialize)]
                struct P {
                    id: Uuid,
                    group: Uuid,
                }
                let p: P = args(params)?;
                o.mutate(|v| Ok(v.move_entry(p.id, p.group)?))?;
                (p.id, "move")
            }
            "entries.attach" => {
                #[derive(Deserialize)]
                struct P {
                    id: Uuid,
                    path: PathBuf,
                }
                let p: P = args(params)?;
                if std::fs::metadata(&p.path)?.len() > MAX_ATTACHMENT {
                    return Err(ApiError::invalid("файл больше 20 МБ"));
                }
                let name = p.path.file_name().unwrap_or_default().to_string_lossy().into_owned();
                let data = std::fs::read(&p.path)?;
                o.mutate(|v| {
                    let mut e = v.database_mut().entry_mut(EntryId::from(p.id)).ok_or_else(ApiError::not_found)?;
                    e.edit_tracking(|t| {
                        t.as_mut().remove_attachment_by_name(&name);
                        t.add_attachment(name.clone(), Field::protected(data));
                    });
                    Ok(())
                })?;
                (p.id, "attach")
            }
            "entries.detach" => {
                #[derive(Deserialize)]
                struct P {
                    id: Uuid,
                    name: String,
                }
                let p: P = args(params)?;
                o.mutate(|v| {
                    let mut e = v.database_mut().entry_mut(EntryId::from(p.id)).ok_or_else(ApiError::not_found)?;
                    e.edit_tracking(|t| t.as_mut().remove_attachment_by_name(&p.name));
                    Ok(())
                })?;
                (p.id, "detach")
            }
            _ => return Err(unknown(method)),
        };
        let e = o.vault.entry(id)?;
        let result = view(o, e.clone())?;
        self.log(&mut g, entry_event(caller, action, &e, ""))?;
        self.emit("entries");
        Ok(result)
    }

    pub(crate) fn call_generate(&self, caller: Caller, method: &str, params: Value) -> Result<Value> {
        let answer = |v: &str, bits: f64| Ok(json!({ "value": v, "bits": bits }));
        match method {
            "generate.password" => {
                let o: PasswordOptions = args(params)?;
                let v = generate::password(&o)?;
                let sets = [(o.lower, 26), (o.upper, 26), (o.digits, 10), (o.symbols, 24)];
                let size: u32 = sets.iter().filter(|s| s.0).map(|s| s.1).sum();
                answer(&v, v.chars().count() as f64 * f64::from(size).log2())
            }
            "generate.passphrase" => {
                #[derive(Deserialize)]
                struct P {
                    words: usize,
                    separator: String,
                }
                let p: P = args(params)?;
                let (v, bits) = generate::passphrase(p.words, &p.separator)?;
                answer(&v, bits)
            }
            "generate.token" => {
                #[derive(Deserialize)]
                struct P {
                    bytes: usize,
                }
                let p: P = args(params)?;
                answer(&generate::token(p.bytes)?, p.bytes as f64 * 8.0)
            }
            "password.strength" => {
                #[derive(Deserialize)]
                struct P {
                    password: Zeroizing<String>,
                }
                let p: P = args(params)?;
                let (score, bits) = health::strength(&p.password);
                Ok(json!({ "score": score, "bits": bits }))
            }
            "keys.generate" => {
                #[derive(Deserialize)]
                struct P {
                    title: String,
                    algorithm: KeyAlgorithm,
                    #[serde(default)]
                    comment: String,
                    passphrase: Option<Zeroizing<String>>,
                    group: Option<Uuid>,
                }
                let p: P = args(params)?;
                let key = sshkey::generate(p.algorithm, &p.comment)?;
                self.store_key(caller, &p.title, &key, p.passphrase, p.group)
            }
            "keys.import" => {
                #[derive(Deserialize)]
                struct P {
                    title: String,
                    text: Zeroizing<String>,
                    passphrase: Option<Zeroizing<String>>,
                    group: Option<Uuid>,
                }
                let p: P = args(params)?;
                let pass = p.passphrase.filter(|x| !x.is_empty());
                let key = arsenal_io::parse_key(&p.text, pass.as_ref().map(|x| x.as_str()))?;
                self.store_key(caller, &p.title, &key, pass, p.group)
            }
            "keys.inspect" => {
                let p: Id = args(params)?;
                let text = self.lock().open()?.vault.secret(p.id, S_PRIVATE_KEY)?;
                Ok(serde_json::to_value(sshkey::info(&sshkey::parse(&text, None)?)?)?)
            }
            _ => Err(unknown(method)),
        }
    }

    fn store_key(
        &self,
        caller: Caller,
        title: &str,
        key: &PrivateKey,
        pass: Option<Zeroizing<String>>,
        group: Option<Uuid>,
    ) -> Result<Value> {
        let patch = key_patch(title, key, pass)?;
        let mut g = self.lock();
        let o = g.open()?;
        let id = o.mutate(|v| Ok(v.add_entry(Kind::SshKey, group, &patch)?))?;
        let e = o.vault.entry(id)?;
        let result = view(o, e.clone())?;
        self.log(&mut g, entry_event(caller, "create", &e, ""))?;
        self.emit("entries");
        Ok(result)
    }
}

/// Запись ssh_key. Ключ хранится зашифрованным фразой, если она задана.
pub(crate) fn key_patch(title: &str, key: &PrivateKey, pass: Option<Zeroizing<String>>) -> Result<EntryPatch> {
    let pass = pass.filter(|p| !p.is_empty());
    let info = sshkey::info(key)?;
    let text = sshkey::to_openssh(key, pass.as_ref().map(|p| p.as_str()))?;
    let mut secrets = BTreeMap::from([(S_PRIVATE_KEY.to_owned(), text)]);
    if let Some(p) = pass {
        secrets.insert("Password".into(), p);
    }
    Ok(EntryPatch {
        title: Some(title.trim().to_owned()),
        attrs: BTreeMap::from([
            ("algorithm".into(), info.algorithm),
            ("public_key".into(), info.public_key),
            ("fingerprint".into(), info.fingerprint),
        ]),
        secrets,
        ..Default::default()
    })
}

/// Секрет 2FA, введённый вручную, должен давать код. Импорт эту проверку не проходит намеренно.
/// Сколько раз в минуту расширение может спросить, совпадает ли пароль с сохранённым.
const SAVE_PROBES_PER_MINUTE: usize = 12;
static SAVE_PROBES: Mutex<VecDeque<Instant>> = Mutex::new(VecDeque::new());

fn save_probe_allowed() -> bool {
    let mut q = SAVE_PROBES.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    while q.front().is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60)) {
        q.pop_front();
    }
    if q.len() >= SAVE_PROBES_PER_MINUTE {
        return false;
    }
    q.push_back(now);
    true
}

fn check_totp(p: &EntryPatch) -> Result<()> {
    match p.secrets.get(totp::FIELD).filter(|v| !v.trim().is_empty()) {
        Some(v) => Totp::parse(v).map(drop).map_err(|e| ApiError::invalid(format!("код 2FA: {}", e.0))),
        None => Ok(()),
    }
}

/// Не даёт сохранить в поле ключа то, что ключом не является.
fn check_private_key(p: &EntryPatch) -> Result<()> {
    if let Some(k) = p.secrets.get(S_PRIVATE_KEY).filter(|k| !k.is_empty()) {
        match arsenal_io::parse_key(k, p.secrets.get("Password").map(|x| x.as_str())) {
            // Зашифрованный ключ хранить можно: фраза может лежать в записи или вводиться позже.
            Ok(_) | Err(arsenal_io::Error::PasswordRequired) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
