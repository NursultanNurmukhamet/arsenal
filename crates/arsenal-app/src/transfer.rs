//! Импорт и экспорт поверх arsenal-io: предпросмотр, применение, отмена.

use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
};

use arsenal_core::{
    keepass::db::{EntryId, Value as Field},
    model::{EntryPatch, EntryView, Kind, attr_name},
    vault::{Vault, write_file_atomic},
};
use arsenal_io::{DuplicateIndex, Format, ImportItem, Input, Parsed, Source};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    app::{App, Caller, Inner, args, event, unknown},
    error::{ApiError, Result},
};

/// Живёт только в памяти и сбрасывается при блокировке.
#[derive(Default)]
pub(crate) struct Transfers {
    preview: Option<(Uuid, Parsed)>,
    undo: Option<Undo>,
}

struct Undo {
    id: Uuid,
    added: Vec<Uuid>,
    /// Объединённая запись, длина её истории до импорта и сразу после него.
    merged: Vec<(Uuid, usize, usize)>,
}

impl From<arsenal_io::Error> for ApiError {
    fn from(e: arsenal_io::Error) -> Self {
        use arsenal_io::Error::*;
        match e {
            Core(e) => e.into(),
            Io(e) => e.into(),
            PasswordRequired | WrongPassword => ApiError::new("wrong_key", e.to_string()),
            Unsupported(_) | UnknownFormat => ApiError::new("unsupported", e.to_string()),
            _ => ApiError::invalid(e.to_string()),
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Action {
    Add,
    Skip,
    Merge,
    Copy,
}

fn parse(
    source: Source,
    path: Option<&Path>,
    home: &Path,
    password: Option<&str>,
    mapping: Option<&BTreeMap<String, String>>,
) -> Result<Parsed> {
    let need = || ApiError::invalid("не выбран файл");
    match source {
        Source::SshDir => Ok(arsenal_io::parse_ssh_dir(path.unwrap_or(&home.join(".ssh")), password)?),
        Source::Auto if path.is_some_and(Path::is_dir) => Ok(arsenal_io::parse_ssh_dir(path.ok_or_else(need)?, password)?),
        Source::Putty if path.is_none() => putty_sessions(),
        _ => {
            let default = home.join(".ssh").join("known_hosts");
            let path = match path {
                Some(p) => p,
                None if source == Source::KnownHosts => &default,
                None => return Err(need()),
            };
            if std::fs::metadata(path)?.len() > arsenal_io::MAX_CONTAINER as u64 {
                return Err(ApiError::invalid("файл слишком большой"));
            }
            let bytes = Zeroizing::new(std::fs::read(path)?);
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            Ok(arsenal_io::parse(source, &Input { bytes: &bytes, file_name: &name, password, mapping })?)
        }
    }
}

#[cfg(windows)]
fn putty_sessions() -> Result<Parsed> {
    Ok(arsenal_io::parse_putty_sessions(&arsenal_io::read_putty_sessions()?))
}

#[cfg(not(windows))]
fn putty_sessions() -> Result<Parsed> {
    Err(ApiError::new("unsupported", "сессии PuTTY читаются из реестра только в Windows; выберите файл .ppk"))
}

fn group_for(v: &mut Vault, path: &[String], cache: &mut HashMap<Vec<String>, Uuid>) -> Result<Option<Uuid>> {
    let mut parent = None;
    for depth in 1..=path.len() {
        let key = path[..depth].to_vec();
        parent = Some(match cache.get(&key) {
            Some(id) => *id,
            None => {
                let root = v.database().root().id().uuid();
                let under = parent.unwrap_or(root);
                let same = v.groups().into_iter().find(|g| g.parent == Some(under) && g.name == path[depth - 1]);
                let id = match same {
                    Some(g) => g.id,
                    None => v.add_group(parent, &path[depth - 1])?,
                };
                cache.insert(key, id);
                id
            }
        });
    }
    Ok(parent)
}

/// При объединении заполняются только пустые поля: существующие данные импорт не перезаписывает.
fn fill_gaps(old: &EntryView, new: &EntryPatch) -> EntryPatch {
    let keep = |have: &str, v: &Option<String>| v.clone().filter(|_| have.is_empty());
    // Одно и то же имя может быть и обычным полем, и секретом: занято в любом случае.
    let mut taken: Vec<&str> = old.attrs.keys().chain(&old.secrets).map(|n| attr_name(n)).collect();
    if !old.notes.is_empty() {
        taken.push("Notes");
    }
    let free = |name: &str| !taken.contains(&attr_name(name));
    let mut tags = old.tags.clone();
    tags.extend(new.tags.iter().flatten().cloned());
    EntryPatch {
        username: keep(&old.username, &new.username),
        url: keep(&old.url, &new.url),
        notes: keep(&old.notes, &new.notes).filter(|_| old.kind != Kind::Note),
        tags: Some(tags),
        attrs: new.attrs.iter().filter(|(k, _)| free(k)).map(|(k, v)| (k.clone(), v.clone())).collect(),
        secrets: new.secrets.iter().filter(|(k, _)| free(k)).map(|(k, v)| (k.clone(), v.clone())).collect(),
        ..Default::default()
    }
}

impl App {
    pub(crate) fn call_transfer(&self, caller: Caller, method: &str, params: Value) -> Result<Value> {
        match method {
            "import.preview" => self.import_preview(params),
            "import.apply" => self.import_apply(caller, params),
            "import.undo" => {
                #[derive(Deserialize)]
                struct P {
                    undo: Uuid,
                }
                let p: P = args(params)?;
                let mut g = self.lock();
                let Some(Undo { added, merged, .. }) = g.transfers.undo.take_if(|u| u.id == p.undo) else {
                    return Err(ApiError::invalid("этот импорт уже нельзя отменить"));
                };
                let (removed, kept) = g.open()?.mutate(|v| {
                    let (mut n, mut kept) = (0, 0);
                    for id in &added {
                        if let Some(mut e) = v.database_mut().entry_mut(EntryId::from(*id)) {
                            e.track_changes().remove();
                            n += 1;
                        }
                    }
                    for (id, before, after) in &merged {
                        // История растёт с начала. Запись, изменённую после импорта, отмена не трогает.
                        match v.entry(*id) {
                            Ok(e) if e.history == *after && after > before => v.restore_version(*id, after - before - 1)?,
                            Ok(_) => kept += 1,
                            Err(_) => {}
                        }
                    }
                    Ok((n, kept))
                })?;
                self.log(&mut g, event(caller, "import_undo", format!("удалено: {removed}")))?;
                self.emit("entries");
                Ok(json!({ "removed": removed, "kept": kept }))
            }
            "export.run" => self.export(caller, params),
            _ => Err(unknown(method)),
        }
    }

    fn import_preview(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            source: String,
            path: Option<PathBuf>,
            password: Option<Zeroizing<String>>,
            mapping: Option<BTreeMap<String, String>>,
        }
        let p: P = args(params)?;
        let source = Source::parse(&p.source).ok_or_else(|| ApiError::invalid("неизвестный источник импорта"))?;
        self.lock().open()?;
        let password = p.password.as_ref().map(|x| x.as_str()).filter(|x| !x.is_empty());
        let parsed = parse(source, p.path.as_deref(), &self.host.home()?, password, p.mapping.as_ref())?;
        self.keep_preview(parsed)
    }

    /// Запоминает разобранный источник и возвращает строки предпросмотра без значений секретов.
    fn keep_preview(&self, parsed: Parsed) -> Result<Value> {
        let mut g = self.lock();
        let v = &g.open()?.vault;
        let live: Vec<EntryView> = v.entries().into_iter().filter(|e| !e.trashed).collect();
        let index = DuplicateIndex::new(&live, arsenal_io::vault_fingerprints(v));
        let text = |v: &Option<String>| v.clone().unwrap_or_default();
        let rows: Vec<Value> = parsed
            .items
            .iter()
            .enumerate()
            .map(|(i, it)| {
                json!({
                    "index": i, "kind": it.kind, "title": text(&it.patch.title), "username": text(&it.patch.username),
                    "host": it.patch.attrs.get("host").cloned().unwrap_or_else(|| text(&it.patch.url)),
                    "secrets": it.patch.secrets.keys().collect::<Vec<_>>(), "duplicate_of": index.find(it), "error": it.error,
                })
            })
            .collect();
        let token = Uuid::new_v4();
        let answer = json!({ "token": token, "source": parsed.source.as_str(), "columns": parsed.columns, "rows": rows,
            "plaintext_source": parsed.plaintext });
        g.transfers.preview = Some((token, parsed));
        Ok(answer)
    }

    fn import_apply(&self, caller: Caller, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct Row {
            index: usize,
            action: Action,
        }
        #[derive(Deserialize)]
        struct P {
            token: Uuid,
            rows: Vec<Row>,
        }
        let p: P = args(params)?;
        let mut g = self.lock();
        g.open()?;
        let Some((_, parsed)) = g.transfers.preview.take_if(|x| x.0 == p.token) else {
            return Err(ApiError::invalid("предпросмотр устарел, выберите файл заново"));
        };
        let actions: HashMap<usize, Action> = p.rows.iter().map(|r| (r.index, r.action)).collect();
        let (answer, note) = self.apply_parsed(&mut g, &parsed, &actions)?;
        self.log(&mut g, event(caller, "import", note))?;
        self.emit("entries");
        Ok(answer)
    }

    /// Записывает выбранные строки в хранилище одной операцией. Возвращает ответ и строку для журнала.
    fn apply_parsed(&self, g: &mut Inner, parsed: &Parsed, actions: &HashMap<usize, Action>) -> Result<(Value, String)> {
        let source = parsed.source.as_str();
        let live: Vec<EntryView> = g.open()?.vault.entries().into_iter().filter(|e| !e.trashed).collect();
        let index = DuplicateIndex::new(&live, arsenal_io::vault_fingerprints(&g.open()?.vault));

        let o = g.open()?;
        let (added, merged, skipped, errors) = o.mutate(|v| {
            let (mut added, mut merged, mut skipped, mut errors) = (vec![], BTreeMap::new(), 0, vec![]);
            let mut ids: HashMap<usize, Uuid> = HashMap::new();
            let mut groups = HashMap::new();
            for (i, it) in parsed.items.iter().enumerate() {
                let name = it.patch.title.clone().unwrap_or_default();
                if let Some(e) = &it.error {
                    errors.push(format!("{name}: {e}"));
                    continue;
                }
                let duplicate = index.find(it);
                let action = actions.get(&i).copied().unwrap_or(Action::Skip);
                let result = match (action, duplicate) {
                    (Action::Skip, _) => {
                        skipped += 1;
                        // Ссылки на пропущенный дубль ведут на уже существующую запись.
                        if let Some(d) = duplicate {
                            ids.insert(i, d);
                        }
                        continue;
                    }
                    (Action::Merge, Some(d)) => {
                        let before = v.entry(d)?.history;
                        merged.entry(d).or_insert(before);
                        merge(v, d, it).map(|_| (d, false))
                    }
                    _ => add(v, it, &mut groups).map(|id| (id, true)),
                };
                match result {
                    Ok((id, new)) => {
                        ids.insert(i, id);
                        if new {
                            added.push(id);
                        }
                    }
                    Err(e) => errors.push(format!("{name}: {e}")),
                }
            }
            for (i, it) in parsed.items.iter().enumerate() {
                let Some(id) = ids.get(&i).filter(|id| added.contains(id)) else { continue };
                let link = |r: Option<usize>| r.and_then(|r| ids.get(&r)).map(Uuid::to_string);
                let attrs: BTreeMap<String, String> = [("key", link(it.key_ref)), ("jump", link(it.jump_ref))]
                    .into_iter()
                    .filter_map(|(k, v)| Some((k.into(), v?)))
                    .collect();
                if !attrs.is_empty() {
                    v.update_entry(*id, &EntryPatch { attrs, ..Default::default() })?;
                }
            }
            let merged = merged.into_iter().map(|(id, n)| Ok((id, n, v.entry(id)?.history))).collect::<Result<Vec<_>>>()?;
            Ok((added, merged, skipped, errors))
        })?;
        let undo = Uuid::new_v4();
        let answer = json!({ "added": added.len(), "merged": merged.len(), "skipped": skipped, "errors": errors, "undo": undo });
        let note = format!("{source}: добавлено {}, объединено {}, пропущено {skipped}", added.len(), merged.len());
        g.transfers.undo = Some(Undo { id: undo, added, merged });
        Ok((answer, note))
    }

    /// Переменные CI/CD GitLab: запрос выполняет приложение с токеном из записи `account`.
    /// Значения попадают сразу в предпросмотр импорта и наружу не выходят.
    pub(crate) async fn import_gitlab(&self, caller: Caller, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            account: Uuid,
            project: String,
            #[serde(default)]
            target: String,
        }
        let p: P = args(params)?;
        let e = self.lock().open()?.vault.entry(p.account)?;
        if e.trashed {
            return Err(ApiError::invalid("запись в корзине"));
        }
        let (_, project) = gitlab_target(&p.target, &p.project)?;
        // Токен уходит на сервер и при неудаче, поэтому в журнал попадает любой исход.
        let result = self.gitlab_variables(&e, &p.target, &project).await;
        let (note, outcome) = match &result {
            Ok((_, count)) => (format!("{project}: переменных {count}"), "ok"),
            Err(err) => (format!("{project}: {}", err.code), "error"),
        };
        let mut record = crate::app::entry_event(caller, "gitlab_fetch", &e, note);
        record.outcome = outcome.into();
        self.log(&mut self.lock(), record)?;
        self.keep_preview(result?.0)
    }

    /// То же для агента ИИ, после подтверждения владельца: новые записи добавляются, существующие не
    /// меняются. Агент получает только числа.
    pub(crate) async fn import_gitlab_for_agent(&self, e: &EntryView, target: &str, project: &str) -> Result<(Value, String)> {
        let (parsed, count) = self.gitlab_variables(e, target, project).await?;
        let mut g = self.lock();
        let v = &g.open()?.vault;
        let live: Vec<EntryView> = v.entries().into_iter().filter(|e| !e.trashed).collect();
        let index = DuplicateIndex::new(&live, arsenal_io::vault_fingerprints(v));
        let actions: HashMap<usize, Action> = parsed
            .items
            .iter()
            .enumerate()
            .map(|(i, it)| (i, if it.error.is_some() || index.find(it).is_some() { Action::Skip } else { Action::Add }))
            .collect();
        // Отмена последнего импорта принадлежит владельцу: импорт агента её не занимает.
        let owners_undo = g.transfers.undo.take();
        let applied = self.apply_parsed(&mut g, &parsed, &actions);
        g.transfers.undo = owners_undo;
        let (answer, note) = applied?;
        drop(g);
        self.emit("entries");
        let errors = answer["errors"].as_array().map_or(0, Vec::len);
        let short = json!({ "variables": count, "entries_added": answer["added"], "entries_skipped": answer["skipped"], "errors": errors });
        Ok((short, note))
    }

    /// Запрос к API GitLab с входом из записи. Тело ответа с ошибкой не показывается: в нём может
    /// оказаться что угодно.
    async fn gitlab_get(&self, e: &EntryView, path: &str) -> Result<crate::webauth::Response> {
        use crate::webauth;
        const MAX_ANSWER: usize = 8 * 1024 * 1024;
        let scheme = webauth::Scheme::of(e)?;
        let auth = {
            let mut g = self.lock();
            let o = g.open()?;
            let secret = o.vault.secret(e.id, &scheme.field(e))?;
            o.touch(e.id);
            scheme.header(&e.username, &secret)
        };
        let req = webauth::build(e, "GET", path, &BTreeMap::new(), None)?;
        let r = webauth::send(&req, auth, std::time::Duration::from_secs(30), MAX_ANSWER, 0).await?;
        match r.status {
            200 if r.overflow => Err(ApiError::new("too_large", "ответ GitLab слишком большой")),
            200 => Ok(r),
            401 => Err(ApiError::denied("GitLab не принял токен из этой записи (401)")),
            403 => Err(ApiError::denied("у токена нет прав на переменные: нужна область api и роль Maintainer (403)")),
            404 => Err(ApiError::new("not_found", "проект или группа не найдены, либо токену они недоступны (404)")),
            code => Err(ApiError::new("io", format!("GitLab ответил кодом {code}"))),
        }
    }

    async fn gitlab_variables(&self, e: &EntryView, target: &str, project: &str) -> Result<(Parsed, usize)> {
        let (kind, project) = gitlab_target(target, project)?;
        // GitLab бывает установлен не в корне сайта (https://host/gitlab): тогда путь берётся из адреса записи.
        let first = match self.gitlab_fetch(e, "", kind, &project).await {
            Err(err) if matches!(err.code, "not_found" | "not_gitlab") => err,
            other => return other,
        };
        match install_prefix(&e.url) {
            Some(prefix) => self.gitlab_fetch(e, &prefix, kind, &project).await.map_err(|_| first),
            None => Err(first),
        }
    }

    async fn gitlab_fetch(&self, e: &EntryView, prefix: &str, kind: &'static str, project: &str) -> Result<(Parsed, usize)> {
        const PAGE: usize = 100;
        const MAX_PAGES: usize = 100;
        const MAX_TOTAL: usize = 8 * 1024 * 1024;
        let not_gitlab = || ApiError::new("not_gitlab", "ответ не похож на GitLab: проверьте адрес в записи");
        let api = format!("{prefix}/api/v4/{kind}/{}", project.replace('/', "%2F"));
        // По номеру узнаём путь: он нужен для названия записи, ссылки и поиска дублей.
        let name = if project.bytes().all(|b| b.is_ascii_digit()) {
            let r = self.gitlab_get(e, &api).await?;
            let about: Value = serde_json::from_str(&r.body).map_err(|_| not_gitlab())?;
            let field = if kind == "groups" { "full_path" } else { "path_with_namespace" };
            gitlab_target("", about[field].as_str().ok_or_else(not_gitlab)?).map_err(|_| not_gitlab())?.1
        } else {
            project.to_owned()
        };
        let mut all = Zeroizing::new(String::from("["));
        let mut count = 0;
        let mut complete = false;
        for page in 1..=MAX_PAGES {
            let r = self.gitlab_get(e, &format!("{api}/variables?per_page={PAGE}&page={page}")).await?;
            let next = r.next_page;
            let body = Zeroizing::new(r.body);
            let here = serde_json::from_str::<Vec<serde::de::IgnoredAny>>(&body).map_err(|_| not_gitlab())?.len();
            count += here;
            // Страницы склеиваются в один список: среда, разбитая между страницами, останется одной записью.
            let inner = body.trim().strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or("").trim();
            if all.len() + inner.len() + 2 > MAX_TOTAL {
                return Err(ApiError::new("too_large", "переменных GitLab слишком много"));
            }
            if here > 0 {
                if all.len() > 1 {
                    all.push(',');
                }
                all.push_str(inner);
            }
            // Есть ли следующая страница, говорит сам GitLab; без заголовка судим по заполненности.
            let more = match next.as_deref().map(str::trim) {
                Some(n) => !n.is_empty(),
                None => here == PAGE,
            };
            if !more || here == 0 {
                complete = true;
                break;
            }
        }
        if !complete {
            return Err(ApiError::new("too_large", "переменных GitLab слишком много"));
        }
        all.push(']');
        let input = Input { bytes: all.as_bytes(), file_name: &name, password: None, mapping: None };
        let mut parsed = arsenal_io::parse(Source::Gitlab, &input)?;
        // Открытого файла с секретами, который стоило бы удалить после импорта, здесь нет.
        parsed.plaintext = false;
        let base = format!("{}{prefix}", crate::browser::url_for(&e.url));
        let page = if kind == "groups" { format!("{base}/groups/{name}") } else { format!("{base}/{name}") };
        for it in parsed.items.iter_mut().filter(|i| i.error.is_none()) {
            it.patch.url = Some(page.clone());
        }
        Ok((parsed, count))
    }

    fn export(&self, caller: Caller, params: Value) -> Result<Value> {
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct What {
            all: bool,
            group: Option<Uuid>,
            ids: Option<Vec<Uuid>>,
        }
        #[derive(Deserialize)]
        struct P {
            format: String,
            path: PathBuf,
            scope: What,
            password: Option<Zeroizing<String>>,
            master_password: Option<Zeroizing<String>>,
            master_keyfile: Option<PathBuf>,
        }
        let p: P = args(params)?;
        let format = Format::parse(&p.format).ok_or_else(|| ApiError::invalid("неизвестный формат экспорта"))?;
        let mut g = self.lock();
        let o = g.open()?;
        // Секреты покидают хранилище только после повторного ввода мастер-пароля (3.8.3). Это касается и
        // зашифрованных форматов: пароль нового файла задаёт вызывающий, так что без проверки любой, кто
        // дотянулся до открытого приложения, выгрузил бы всё хранилище под своим паролем.
        if format.exposes_secrets() || format.encrypted() {
            let keyfile = p.master_keyfile.map(std::fs::read).transpose()?;
            let ok = p.master_password.is_some_and(|m| o.vault.verify_password(&m, keyfile.as_deref()));
            if !ok {
                return Err(ApiError::new("wrong_key", "для экспорта секретов нужен мастер-пароль хранилища"));
            }
        }
        let groups = o.vault.groups();
        let inside = |mut id: Uuid, root: Uuid| loop {
            if id == root {
                return true;
            }
            match groups.iter().find(|g| g.id == id).and_then(|g| g.parent) {
                Some(p) => id = p,
                None => return false,
            }
        };
        let ids: Vec<Uuid> = o
            .vault
            .entries()
            .iter()
            .filter(|e| !e.trashed)
            .filter(|e| {
                p.scope.all
                    || p.scope.group.is_some_and(|r| inside(e.group, r))
                    || p.scope.ids.as_ref().is_some_and(|l| l.contains(&e.id))
            })
            .map(|e| e.id)
            .collect();
        if ids.is_empty() {
            return Err(ApiError::invalid("нечего экспортировать"));
        }
        // Сравниваются настоящие пути: ссылка на файл хранилища не должна пройти как другой файл.
        let real = |x: &std::path::Path| std::fs::canonicalize(x).unwrap_or_else(|_| x.to_path_buf());
        if real(&p.path) == real(o.vault.path()) || std::fs::symlink_metadata(&p.path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(ApiError::invalid("нельзя экспортировать поверх открытого хранилища или по ссылке"));
        }
        let password = p.password.as_ref().map(|x| x.as_str()).filter(|x| !x.is_empty());
        let data = arsenal_io::export(format, &o.vault, &ids, password)?;
        write_file_atomic(&p.path, &data)?;
        self.log(&mut g, event(caller, "export", format!("{}: {} записей, {}", p.format, ids.len(), p.path.display())))?;
        Ok(json!({ "path": p.path, "count": ids.len() }))
    }
}

fn attach(v: &mut Vault, id: Uuid, it: &ImportItem) {
    if let Some(mut e) = v.database_mut().entry_mut(EntryId::from(id)) {
        for (name, data) in &it.attachments {
            if e.as_ref().attachment_by_name(name).is_none() {
                e.add_attachment(name.clone(), Field::protected(data.to_vec()));
            }
        }
    }
}

fn add(v: &mut Vault, it: &ImportItem, groups: &mut HashMap<Vec<String>, Uuid>) -> Result<Uuid> {
    let group = group_for(v, &it.group, groups)?;
    let id = v.add_entry(it.kind, group, &it.patch)?;
    attach(v, id, it);
    Ok(id)
}

fn merge(v: &mut Vault, id: Uuid, it: &ImportItem) -> Result<()> {
    let old = v.entry(id)?;
    v.update_entry(id, &fill_gaps(&old, &it.patch))?;
    attach(v, id, it);
    Ok(())
}

const GITLAB_PLAIN: fn(char) -> bool = |c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/');

/// Раздел API и путь проекта или группы. Путь попадает в адрес запроса и в окно подтверждения,
/// поэтому в нём допустимы только символы путей GitLab.
pub(crate) fn gitlab_target(target: &str, project: &str) -> Result<(&'static str, String)> {
    let kind = match target {
        "" | "project" => "projects",
        "group" => "groups",
        _ => return Err(ApiError::invalid("target: project или group")),
    };
    let project = project.trim().trim_matches('/');
    if project.is_empty()
        || project.len() > 255
        || !project.chars().all(GITLAB_PLAIN)
        || project.contains("..")
        || project.contains("//")
    {
        return Err(ApiError::invalid("укажите путь проекта, например group/project, или его номер"));
    }
    Ok((kind, project.to_owned()))
}

/// Путь из адреса записи, если GitLab установлен не в корне сайта.
fn install_prefix(url: &str) -> Option<String> {
    let rest = url.trim().split_once("://")?.1;
    let path = rest[rest.find('/')?..].split(['?', '#']).next()?.trim_end_matches('/');
    let fits =
        !path.is_empty() && path.len() <= 200 && path.chars().all(GITLAB_PLAIN) && !path.contains("..") && !path.contains("//");
    fits.then(|| path.to_owned())
}
