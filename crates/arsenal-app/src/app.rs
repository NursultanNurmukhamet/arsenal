//! Состояние приложения, сессия и диспетчер методов.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, Weak},
    time::{Duration, Instant, SystemTime},
};

use arsenal_core::{
    agent::{Agent as SshAgent, Confirm},
    keepass::{Database, DatabaseKey},
    model::{EntryView, Kind},
    totp::{self, Totp},
    vault::{KdfParams, Vault, VaultOptions, write_file_atomic},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    agents::AgentRuntime,
    audit::{Audit, Event},
    error::{ApiError, Result},
    health,
    host::Host,
    inventory,
    policy::Policy,
    sealed::{Sealer, VaultKeys},
    settings::{Settings, Store},
    sync,
    transfer::Transfers,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caller {
    Ui,
    Cli,
    /// Расширение браузера через свой канал: только методы `browser.*`.
    Browser,
}

impl Caller {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Caller::Ui => "owner",
            Caller::Cli => "cli",
            Caller::Browser => "browser",
        }
    }
}

/// Методы, доступные из CLI и Ansible.
const CLI_METHODS: &[&str] = &[
    "status",
    "vault.lock",
    "entries.list",
    "entries.get",
    "entries.secret",
    "ssh.load_key",
    "ssh.command",
    "ansible.inventory",
    "agents.emergency_stop",
    "quick_search",
    "export.run",
];

/// Методы для расширения браузера. Пароль отдаётся только записи с адресом этой страницы.
const BROWSER_METHODS: &[&str] =
    &["browser.status", "browser.logins", "browser.fill", "browser.copy_totp", "browser.save", "browser.show"];

/// Фоновые опросы интерфейса. Они не продлевают сессию.
const PASSIVE: &[&str] = &[
    "status",
    "totp.code",
    "agents.approvals",
    "agents.list",
    "audit.list",
    "ssh.check",
    "entries.list",
    "groups.list",
    "settings.get",
];

/// Зашифрованное состояние, связанное с хранилищем.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct State {
    pub policy: Policy,
    pub usage: HashMap<Uuid, (u64, DateTime<Utc>)>,
    /// Растёт при каждом изменении агентов и белого списка. По нему виден откат файла состояния.
    pub policy_version: u64,
}

/// Что закреплено в самом хранилище для этого устройства: версия правил агентов и голова журнала.
/// Файлы `state.bin` и `audit.db` лежат рядом и зашифрованы, но их можно заменить старой копией
/// или удалить. Якорь внутри KDBX показывает, что они старее, чем должны быть.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Anchor {
    policy: u64,
    audit_seq: i64,
    audit_hash: String,
}

/// Имя поля в общих данных KDBX. Якорь свой у каждого устройства: журнал и состояние не синхронизируются.
const ANCHOR: &str = "Arsenal.Anchor.";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) struct Open {
    pub vault: Vault,
    pub audit: Audit,
    pub state: State,
    sealer: Sealer,
    state_path: PathBuf,
    device: Uuid,
}

impl Open {
    pub fn save_state(&self) -> Result<()> {
        self.sealer.write_json(&self.state_path, b"state", &self.state)
    }

    /// Сохраняет изменение агентов или белого списка и закрепляет новую версию в хранилище.
    pub fn save_policy(&mut self) -> Result<()> {
        self.state.policy_version += 1;
        self.save_state()?;
        // Без якоря откат этого изменения просто не будет замечен; само изменение уже сохранено.
        let _ = self.anchor_now();
        Ok(())
    }

    /// Записывает якорь в базу в памяти. На диск он попадёт со следующим сохранением хранилища.
    fn set_anchor(&mut self) -> Result<()> {
        use arsenal_core::keepass::db::{CustomDataItem, CustomDataValue, Times};
        let (seq, hash) = self.audit.head();
        let anchor = Anchor { policy: self.state.policy_version, audit_seq: seq, audit_hash: hex(&hash) };
        let item = CustomDataItem {
            value: Some(CustomDataValue::String(serde_json::to_string(&anchor)?)),
            last_modification_time: Some(Times::now()),
        };
        self.vault.database_mut().meta.custom_data.insert(format!("{ANCHOR}{}", self.device), item);
        Ok(())
    }

    /// Закрепляет текущую голову журнала и версию правил: при блокировке и после изменения правил.
    pub fn anchor_now(&mut self) -> Result<()> {
        self.set_anchor()?;
        Ok(self.vault.save()?)
    }

    /// Сверяет состояние и журнал с якорем. Возвращает описания расхождений для журнала и уведомления.
    fn check_anchor(&mut self) -> Result<Vec<(&'static str, String)>> {
        use arsenal_core::keepass::db::CustomDataValue;
        let name = format!("{ANCHOR}{}", self.device);
        let data = &self.vault.database().meta.custom_data;
        let anchor: Option<Anchor> = match data.get(&name).and_then(|i| i.value.as_ref()) {
            Some(CustomDataValue::String(s)) => serde_json::from_str(s).ok(),
            _ => None,
        };
        let others = data.keys().any(|k| k.starts_with(ANCHOR) && *k != name);
        let mut found = vec![];
        let Some(anchor) = anchor else {
            if others {
                found.push(("new_device", "хранилище впервые открыто на этом устройстве: журнал начат заново".to_owned()));
            }
            return Ok(found);
        };
        if self.state.policy_version < anchor.policy {
            // Старая копия состояния вернула бы отозванные токены и удалённые правила.
            self.state.policy.agents.iter_mut().for_each(|a| a.revoked = true);
            self.state.policy.whitelist = Policy::default().whitelist;
            self.state.policy_version = anchor.policy;
            self.save_state()?;
            found.push((
                "state_rollback",
                "файл состояния старее хранилища: все агенты ИИ отозваны, белый список сброшен".to_owned(),
            ));
        }
        let mut hash = [0u8; 32];
        let known = anchor.audit_hash.len() == 64
            && hash.iter_mut().enumerate().all(|(i, b)| {
                u8::from_str_radix(anchor.audit_hash.get(i * 2..i * 2 + 2).unwrap_or("zz"), 16).map(|v| *b = v).is_ok()
            });
        if !known || !self.audit.contains(anchor.audit_seq, &hash)? {
            self.audit.mark_gap();
            found.push((
                "audit_gap",
                format!(
                    "в журнале нет строки {}, которая была при последнем сохранении: журнал усечён или заменён",
                    anchor.audit_seq
                ),
            ));
        }
        Ok(found)
    }

    pub fn touch(&mut self, id: Uuid) {
        let u = self.state.usage.entry(id).or_insert((0, Utc::now()));
        *u = (u.0 + 1, Utc::now());
        // Статистика вспомогательная: ошибка записи не должна мешать подключению.
        let _ = self.save_state();
    }

    /// Изменение либо целиком попадает на диск, либо отменяется и в памяти.
    pub fn mutate<T>(&mut self, f: impl FnOnce(&mut Vault) -> Result<T>) -> Result<T> {
        let before = self.vault.database().clone();
        let result = f(&mut self.vault).and_then(|r| {
            self.set_anchor()?;
            self.vault.save()?;
            Ok(r)
        });
        if result.is_err() {
            *self.vault.database_mut() = before;
        }
        result
    }
}

pub(crate) struct Inner {
    pub store: Store,
    pub open: Option<Open>,
    last_activity: (Instant, DateTime<Utc>),
    failures: u32,
    retry_after: Option<Instant>,
    pub agents: AgentRuntime,
    pub transfers: Transfers,
    last_backup_check: Option<Instant>,
    network: bool,
}

impl Inner {
    pub fn open(&mut self) -> Result<&mut Open> {
        self.open.as_mut().ok_or_else(ApiError::locked)
    }
}

pub struct App {
    pub(crate) inner: Mutex<Inner>,
    pub(crate) host: Arc<dyn Host>,
    pub(crate) ssh_agent: SshAgent,
    pub(crate) mcp: Mutex<Option<tokio::task::JoinHandle<()>>>,
    dir: PathBuf,
}

pub(crate) fn args<T: DeserializeOwned>(v: Value) -> Result<T> {
    Ok(serde_json::from_value(if v.is_null() { json!({}) } else { v })?)
}

#[derive(Deserialize)]
pub(crate) struct Id {
    pub id: Uuid,
}

#[derive(Deserialize)]
pub(crate) struct Ref {
    pub id: Option<String>,
    pub name: Option<String>,
}

#[derive(Deserialize)]
struct Credentials {
    path: String,
    password: Zeroizing<String>,
    keyfile: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    org: Option<String>,
}

#[derive(Deserialize)]
struct PathArg {
    path: PathBuf,
}

/// Что сохраняется для быстрой разблокировки (в зашифрованном виде, см. arsenal-platform).
#[derive(Serialize, Deserialize)]
struct QuickSecret {
    password: Zeroizing<String>,
    keyfile: Option<Vec<u8>>,
}

/// В общей папке лежат копии разных хранилищ: файлы с одинаковым именем различает номер хранилища.
fn backup_name(vault: &Vault) -> String {
    let id = VaultKeys::read(vault.database()).map(|k| k.id.simple().to_string()).unwrap_or_default();
    format!("{}-{}", file_name(vault.path()), id.get(..8).unwrap_or("0"))
}

fn file_name(path: &Path) -> String {
    path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
}

fn read_keyfile(path: Option<&str>) -> Result<Option<Vec<u8>>> {
    let Some(p) = path.filter(|p| !p.is_empty()) else { return Ok(None) };
    if std::fs::metadata(p)?.len() > 16 * 1024 * 1024 {
        return Err(ApiError::invalid("ключевой файл слишком большой"));
    }
    Ok(Some(std::fs::read(p)?))
}

pub(crate) fn event(caller: Caller, action: &str, detail: impl Into<String>) -> Event {
    Event {
        actor: caller.name().into(),
        action: action.into(),
        detail: detail.into(),
        outcome: "ok".into(),
        ..Default::default()
    }
}

pub(crate) fn entry_event(caller: Caller, action: &str, e: &EntryView, detail: impl Into<String>) -> Event {
    Event { entry: Some(e.id), entry_title: Some(e.title.clone()), ..event(caller, action, detail) }
}

impl App {
    /// Создаёт приложение. Вызывать внутри многопоточной среды tokio.
    pub fn start(dir: &Path, host: Arc<dyn Host>, agent_endpoint: &str) -> Result<Arc<Self>> {
        let store = Store::load(dir)?;
        let slot: Arc<Mutex<Weak<App>>> = Arc::default();
        let ask = slot.clone();
        let confirm: Confirm = Arc::new(move |key| {
            let app = ask.lock().ok().and_then(|w| w.upgrade());
            Box::pin(async move {
                match app {
                    Some(a) => a.confirm_key_use(key).await,
                    None => false,
                }
            })
        });
        let ssh_agent = SshAgent::start_with(agent_endpoint, Some(confirm))
            .map_err(|e| ApiError::new("in_use", format!("Arsenal уже запущен или канал ssh-agent занят: {e}")))?;
        let app = Arc::new(App {
            inner: Mutex::new(Inner {
                store,
                open: None,
                last_activity: (Instant::now(), Utc::now()),
                failures: 0,
                retry_after: None,
                agents: AgentRuntime::default(),
                transfers: Transfers::default(),
                last_backup_check: None,
                network: false,
            }),
            host,
            ssh_agent,
            mcp: Mutex::new(None),
            dir: dir.to_path_buf(),
        });
        *slot.lock().unwrap_or_else(|e| e.into_inner()) = Arc::downgrade(&app);
        let weak = Arc::downgrade(&app);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                let Some(app) = weak.upgrade() else { break };
                tokio::task::block_in_place(|| app.tick());
            }
        });
        app.restart_mcp()?;
        Ok(app)
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn settings(&self) -> Settings {
        self.lock().store.local.settings.clone()
    }

    pub fn agent_endpoint(&self) -> &str {
        self.ssh_agent.endpoint()
    }

    pub(crate) fn emit(&self, kind: &str) {
        self.host.emit(json!({ "type": kind }));
    }

    pub(crate) fn log(&self, g: &mut Inner, event: Event) -> Result<()> {
        g.open()?.audit.append(event)?;
        self.emit("audit");
        Ok(())
    }

    pub fn active(&self) {
        self.lock().last_activity = (Instant::now(), Utc::now());
    }

    /// Последние использованные серверы для меню трея. `None`, если хранилище закрыто.
    pub fn recent_servers(&self, limit: usize) -> Option<Vec<(String, String)>> {
        let g = self.lock();
        let o = g.open.as_ref()?;
        let mut list: Vec<(DateTime<Utc>, EntryView)> = o
            .vault
            .entries()
            .into_iter()
            .filter(|e| e.kind == Kind::Server && !e.trashed)
            .filter_map(|e| o.state.usage.get(&e.id).map(|u| (u.1, e)))
            .collect();
        list.sort_by_key(|(t, _)| std::cmp::Reverse(*t));
        Some(list.into_iter().take(limit).map(|(_, e)| (e.id.to_string(), e.title)).collect())
    }

    fn tick(&self) {
        let mut g = self.lock();
        let Some(open) = g.open.as_ref() else { return };
        let name = backup_name(&open.vault);
        let s = g.store.local.settings.clone();
        let limit = Duration::from_secs(u64::from(s.lock_minutes) * 60);
        let wall = (Utc::now() - g.last_activity.1).to_std().unwrap_or_default();
        if g.last_activity.0.elapsed() >= limit || wall >= limit {
            drop(g);
            self.lock_vault("idle");
            return;
        }
        if s.lock_on_network_loss {
            let before = std::mem::replace(&mut g.network, network_present());
            if before && !g.network {
                drop(g);
                self.lock_vault("network");
                return;
            }
        }
        if g.last_backup_check.is_some_and(|t| t.elapsed() < Duration::from_secs(600)) {
            return;
        }
        g.last_backup_check = Some(Instant::now());
        let Some(folder) = s.backup_folder.filter(|f| !f.is_empty()) else { return };
        let period = Duration::from_secs(u64::from(s.backup_hours) * 3600);
        let due = newest_backup(Path::new(&folder), &name).is_none_or(|t| t.elapsed().unwrap_or_default() >= period);
        if due && let Err(e) = self.backup(&mut g, &folder, s.backup_keep as usize) {
            self.host.notify("Arsenal", &format!("Резервная копия не создана: {e}"));
        }
    }

    /// Блокировка: ключи уходят из агента, агенты ИИ приостанавливаются.
    pub fn lock_vault(&self, reason: &str) {
        let mut g = self.lock();
        // Под общей блокировкой: иначе начатое подключение добавило бы ключ уже после очистки.
        self.ssh_agent.ring.clear();
        g.agents.stop_all();
        g.transfers = Transfers::default();
        if let Some(mut open) = g.open.take() {
            let _ = open.audit.append(event(Caller::Ui, "lock", reason));
            // Голова журнала закрепляется в хранилище: усечение записей этого сеанса будет видно.
            // Файл могла изменить синхронизация: тогда якорь остаётся прежним.
            let _ = open.anchor_now();
        }
        drop(g);
        // В буфере обмена мог остаться скопированный секрет.
        self.host.clear_clipboard();
        self.emit("status");
    }

    pub(crate) fn status(&self, g: &mut Inner) -> Value {
        let problem = self.host.quick_unlock_problem();
        let recent: Vec<Value> = g
            .store
            .local
            .recent
            .iter()
            .map(|p| {
                let path = Path::new(p);
                let acc = g.store.local.accounts.get(p);
                json!({
                    "path": p,
                    "name": file_name(path),
                    "label": acc.and_then(|a| a.name.clone()),
                    "org": acc.and_then(|a| a.org.clone()),
                    "quick_unlock": self.host.quick_exists(path),
                })
            })
            .collect();
        let left = chrono::Duration::minutes(i64::from(g.store.local.settings.lock_minutes));
        let open = g.open.as_ref();
        let current = open.map(|o| o.vault.path().display().to_string()).or(g.store.local.recent.first().cloned());
        let agents = open.map_or(0, |o| o.state.policy.agents.iter().filter(|a| a.usable()).count());
        let account = current.as_deref().and_then(|p| g.store.local.accounts.get(p));
        json!({
            "state": if open.is_some() { "unlocked" } else if recent.is_empty() { "no_vault" } else { "locked" },
            "name": current.as_deref().map(|p| file_name(Path::new(p))),
            "label": account.and_then(|a| a.name.clone()),
            "org": account.and_then(|a| a.org.clone()),
            "vault": current,
            "recent": recent,
            "locks_at": open.map(|_| g.last_activity.1 + left),
            "loaded_keys": self.ssh_agent.ring.list(),
            "active_agents": agents,
            "quick_unlock_available": problem.is_none(),
            "quick_unlock_reason": problem,
            "platform": if cfg!(windows) { "windows" } else if cfg!(target_os = "macos") { "macos" } else { "linux" },
            "version": env!("CARGO_PKG_VERSION"),
            "agent_endpoint": self.ssh_agent.endpoint(),
        })
    }

    fn unlock(&self, path: &str, password: &str, keyfile: Option<Vec<u8>>, create: bool) -> Result<()> {
        let mut g = self.lock();
        if let Some(wait) = g.retry_after.and_then(|t| t.checked_duration_since(Instant::now())) {
            let text = format!("слишком много попыток, подождите {} с", wait.as_secs() + 1);
            return Err(ApiError::new("throttled", text));
        }
        let p = Path::new(path);
        if !p.is_absolute() {
            return Err(ApiError::invalid("нужен полный путь к файлу хранилища"));
        }
        if g.open.as_ref().is_some_and(|o| o.vault.path() == p) {
            return Ok(());
        }
        let keep = g.store.local.settings.backup_keep as usize;
        let result = if create {
            Vault::create(p, password, keyfile.as_deref(), &VaultOptions { backups: keep, ..Default::default() })
        } else {
            Vault::open(p, password, keyfile.as_deref(), keep)
        };
        let mut vault = match result {
            Ok(v) => v,
            Err(e) => {
                if matches!(e, arsenal_core::Error::WrongKey) {
                    g.failures += 1;
                    if g.failures >= 3 {
                        let secs = 2u64.saturating_pow(g.failures - 2).min(300);
                        g.retry_after = Some(Instant::now() + Duration::from_secs(secs));
                    }
                }
                return Err(e.into());
            }
        };
        let keys = match VaultKeys::read(vault.database()) {
            Some(k) => k,
            None => {
                let k = VaultKeys::create(vault.database_mut());
                vault.save()?;
                k
            }
        };
        if vault.purge_trash(Utc::now()) > 0 {
            vault.save()?;
        }
        let dir = self.dir.join("vaults").join(keys.id.to_string());
        std::fs::create_dir_all(&dir)?;
        let (sealer, state_path) = (keys.sealer("state"), dir.join("state.bin"));
        let state: State = if state_path.exists() { sealer.read_json(&state_path, b"state")? } else { State::default() };
        let audit = Audit::open(&dir.join("audit.db"), keys.sealer("audit"))?;

        if g.open.is_some() {
            drop(g);
            self.lock_vault("switch");
            g = self.lock();
        }
        let failed = std::mem::take(&mut g.failures);
        g.retry_after = None;
        g.last_activity = (Instant::now(), Utc::now());
        g.last_backup_check = None;
        g.store.remember(path)?;
        let device = self.device_id()?;
        g.open = Some(Open { vault, audit, state, sealer, state_path, device });
        // Откат или удаление файла состояния и журнала: сверка с якорем в самом хранилище.
        let problems = match g.open()?.check_anchor() {
            Ok(p) => p,
            Err(e) => {
                g.open = None;
                return Err(e);
            }
        };
        // Аварийный стоп действует на все хранилища, а токены видны только в открытом. Поэтому отметка
        // не удаляется: в каждом хранилище отзываются агенты, созданные до неё.
        if let Ok(text) = std::fs::read_to_string(self.stop_marker()) {
            let stop = text.trim().parse().unwrap_or_else(|_| Utc::now());
            let o = g.open()?;
            let mut changed = false;
            for a in o.state.policy.agents.iter_mut().filter(|a| !a.revoked && a.created <= stop) {
                a.revoked = true;
                changed = true;
            }
            if changed && let Err(e) = o.save_policy() {
                g.open = None;
                return Err(e);
            }
        }
        for (action, text) in &problems {
            self.log(&mut g, event(Caller::Ui, action, text.clone()))?;
            self.host.notify("Arsenal", &format!("Внимание: {text}."));
        }
        let note =
            if failed > 0 { format!("неудачных попыток перед этим: {failed}") } else { String::new() };
        self.log(&mut g, event(Caller::Ui, if create { "create_vault" } else { "unlock" }, note))?;

        let quick = g.store.local.settings.quick_unlock;
        let soon = Utc::now() + chrono::Duration::days(14);
        let due = g.open()?.vault.entries().iter().filter(|e| !e.trashed && e.expires.is_some_and(|t| t < soon)).count();
        drop(g);
        if due > 0 {
            self.host.notify("Arsenal", &format!("Срок действия истёк или истекает в ближайшие 14 дней, записей: {due}"));
        }
        // Windows Hello показывает окно, поэтому состояние к этому моменту уже не занято.
        if quick && !self.host.quick_exists(p) && self.host.quick_unlock_problem().is_none() {
            let secret = QuickSecret { password: Zeroizing::new(password.to_owned()), keyfile };
            let secret = Zeroizing::new(serde_json::to_vec(&secret)?);
            if let Err(e) = self.host.quick_store(p, &secret) {
                self.host.notify("Arsenal", &format!("Быстрая разблокировка не включена: {e}"));
            }
        }
        self.emit("status");
        Ok(())
    }

    /// Случайный идентификатор этой установки: по нему в хранилище различаются якоря разных устройств.
    fn device_id(&self) -> Result<Uuid> {
        let path = self.dir.join("device-id");
        if let Some(id) = std::fs::read_to_string(&path).ok().and_then(|t| t.trim().parse().ok()) {
            return Ok(id);
        }
        let id = Uuid::new_v4();
        write_file_atomic(&path, id.to_string().as_bytes())?;
        Ok(id)
    }

    pub(crate) fn stop_marker(&self) -> PathBuf {
        self.dir.join("emergency-stop")
    }

    fn backup(&self, g: &mut Inner, folder: &str, keep: usize) -> Result<PathBuf> {
        let o = g.open()?;
        let (name, dir) = (backup_name(&o.vault), Path::new(folder));
        std::fs::create_dir_all(dir)?;
        let path = dir.join(format!("{name}-{}.kdbx", Utc::now().format("%Y%m%dT%H%M%S%3fZ")));
        write_file_atomic(&path, &std::fs::read(o.vault.path())?)?;
        // Пробное восстановление: копия читается тем же ключом.
        let same = o.vault.read_with_same_key(&path).map(|d| d.num_entries() == o.vault.database().num_entries());
        if !same.unwrap_or(false) {
            let _ = std::fs::remove_file(&path);
            return Err(ApiError::internal("резервная копия не прошла проверку"));
        }
        for old in backups(dir, &name).into_iter().skip(keep.max(1)) {
            std::fs::remove_file(old)?;
        }
        self.log(g, event(Caller::Ui, "backup", path.display().to_string()))?;
        Ok(path)
    }

    /// Единая точка входа.
    pub async fn call(self: &Arc<Self>, caller: Caller, method: &str, params: Value) -> Result<Value> {
        if caller == Caller::Cli && !CLI_METHODS.contains(&method) {
            return Err(ApiError::denied("метод недоступен из командной строки"));
        }
        if caller == Caller::Browser && !BROWSER_METHODS.contains(&method) {
            return Err(ApiError::denied("метод недоступен расширению браузера"));
        }
        if caller == Caller::Cli {
            self.cli_gate(method, &params).await?;
        }
        if caller == Caller::Ui && !PASSIVE.contains(&method) {
            self.active();
        }
        match method.split('.').next().unwrap_or("") {
            "agents" => self.call_agents(method, params).await,
            "ssh" | "rotate" => self.call_ssh(caller, method, params).await,
            "health" if method == "health.check_breaches" => self.check_breaches().await,
            // Argon2 и запись файлов блокируют поток.
            "browser" => tokio::task::block_in_place(|| self.call_browser(caller, method, params)),
            "entries" | "groups" | "vpn" => tokio::task::block_in_place(|| self.call_entries(caller, method, params)),
            "generate" | "password" | "keys" => tokio::task::block_in_place(|| self.call_generate(caller, method, params)),
            "import" if method == "import.gitlab" => self.import_gitlab(caller, params).await,
            "import" | "export" => tokio::task::block_in_place(|| self.call_transfer(caller, method, params)),
            "vault" => tokio::task::block_in_place(|| self.call_vault(caller, method, params)),
            "audit" | "sync" | "backup" => tokio::task::block_in_place(|| self.call_files(caller, method, params)),
            _ => tokio::task::block_in_place(|| self.call_misc(caller, method, params)),
        }
    }

    async fn check_breaches(&self) -> Result<Value> {
        let hashes: Vec<(Uuid, [u8; 20])> = {
            let mut g = self.lock();
            let v = &g.open()?.vault;
            let entries = v.entries();
            entries
                .iter()
                .filter(|e| !e.trashed && e.kind != Kind::SshKey)
                .filter_map(|e| v.secret(e.id, "Password").ok().map(|p| (e.id, health::sha1(&p))))
                .collect()
        };
        let checked = hashes.len();
        let breached = health::breached(hashes).await?;
        Ok(json!({ "checked": checked, "breached": breached }))
    }

    fn call_vault(&self, caller: Caller, method: &str, params: Value) -> Result<Value> {
        match method {
            "vault.create" | "vault.unlock" => {
                let c: Credentials = args(params)?;
                let keyfile = read_keyfile(c.keyfile.as_deref())?;
                let create = method == "vault.create";
                self.unlock(&c.path, &c.password, keyfile, create)?;
                // Название и организация задаются при создании; при обычном входе их не трогаем.
                if create && (c.name.is_some() || c.org.is_some()) {
                    self.lock().store.set_account(&c.path, c.name.as_deref(), c.org.as_deref())?;
                }
            }
            "vault.set_account" => {
                #[derive(Deserialize)]
                struct P {
                    path: String,
                    name: Option<String>,
                    org: Option<String>,
                }
                let p: P = args(params)?;
                self.lock().store.set_account(&p.path, p.name.as_deref(), p.org.as_deref())?;
            }
            "vault.quick_unlock" => {
                let p: PathArg = args(params)?;
                let secret: QuickSecret = serde_json::from_slice(&self.host.quick_load(&p.path)?)
                    .map_err(|_| ApiError::new("unsupported", "данные быстрой разблокировки повреждены"))?;
                let r = self.unlock(&p.path.to_string_lossy(), &secret.password, secret.keyfile, false);
                if r.as_ref().is_err_and(|e| e.code == "wrong_key") {
                    self.host.quick_delete(&p.path); // пароль сменили в другой программе
                }
                r?;
            }
            "vault.info" => {
                let mut g = self.lock();
                let c = &g.open()?.vault.database().config;
                return Ok(json!({ "cipher": format!("{:?}", c.outer_cipher_config), "kdf": kdf_view(&c.kdf_config) }));
            }
            // Лист восстановления (3.8.5). Мастер-пароль вводится заново, на диск ничего не пишется.
            "vault.recovery_sheet" => {
                #[derive(Deserialize)]
                struct P {
                    master_password: Zeroizing<String>,
                    master_keyfile: Option<String>,
                }
                let p: P = args(params)?;
                let key = read_keyfile(p.master_keyfile.as_deref())?;
                let mut g = self.lock();
                let o = g.open()?;
                if !o.vault.verify_password(&p.master_password, key.as_deref()) {
                    return Err(ApiError::new("wrong_key", "неверный мастер-пароль или ключевой файл"));
                }
                let code = qrcode::QrCode::new(p.master_password.as_bytes())
                    .map_err(|_| ApiError::invalid("пароль слишком длинный для QR-кода"))?;
                let svg = code.render::<qrcode::render::svg::Color>().min_dimensions(240, 240).build();
                let path = o.vault.path().to_path_buf();
                self.log(&mut g, event(caller, "recovery_sheet", ""))?;
                return Ok(
                    json!({ "name": file_name(&path), "path": path, "keyfile": key.is_some(), "created": Utc::now(), "qr_svg": svg }),
                );
            }
            "vault.lock" => self.lock_vault(caller.name()),
            "vault.forget" => {
                let p: PathArg = args(params)?;
                self.host.quick_delete(&p.path);
                self.lock().store.forget(&p.path.to_string_lossy())?;
            }
            "vault.change_password" => {
                #[derive(Deserialize)]
                struct P {
                    old: Zeroizing<String>,
                    old_keyfile: Option<String>,
                    password: Zeroizing<String>,
                    keyfile: Option<String>,
                }
                let p: P = args(params)?;
                let (old_key, new_key) = (read_keyfile(p.old_keyfile.as_deref())?, read_keyfile(p.keyfile.as_deref())?);
                let mut g = self.lock();
                let o = g.open()?;
                if !o.vault.verify_password(&p.old, old_key.as_deref()) {
                    return Err(ApiError::new("wrong_key", "неверный текущий пароль или ключевой файл"));
                }
                o.vault.change_password(&p.password, new_key.as_deref())?;
                self.host.quick_delete(o.vault.path());
                // Быструю разблокировку после смены пароля включают заново (3.6.3).
                g.store.update(json!({ "quick_unlock": false }))?;
                self.log(&mut g, event(caller, "change_password", ""))?;
                return Ok(Value::Null);
            }
            // Замер без открытого хранилища тоже полезен: при создании новой базы.
            "vault.kdf_benchmark" => {
                #[derive(Deserialize)]
                struct P {
                    memory_mib: u64,
                    iterations: u64,
                    parallelism: u32,
                }
                let p: P = args(params)?;
                let took = arsenal_core::vault::benchmark_kdf(KdfParams {
                    memory_mib: p.memory_mib,
                    iterations: p.iterations,
                    parallelism: p.parallelism,
                })?;
                return Ok(json!({ "ms": took.as_millis() as u64 }));
            }
            // Ключевой файл пишется только туда, куда указал пользователь; хранилище он не меняет.
            "vault.generate_keyfile" => {
                let p: PathArg = args(params)?;
                if p.path.exists() {
                    return Err(ApiError::invalid("файл уже существует: выберите другое имя"));
                }
                write_file_atomic(&p.path, &arsenal_core::vault::generate_keyfile())?;
                return Ok(Value::Null);
            }
            "vault.change_kdf" => {
                #[derive(Deserialize)]
                struct P {
                    memory_mib: u64,
                    iterations: u64,
                    parallelism: u32,
                }
                let p: P = args(params)?;
                let mut g = self.lock();
                let kdf = KdfParams { memory_mib: p.memory_mib, iterations: p.iterations, parallelism: p.parallelism };
                g.open()?.vault.change_kdf(kdf)?;
                let note = format!("{} МБ, {} итераций", p.memory_mib, p.iterations);
                self.log(&mut g, event(caller, "change_kdf", note))?;
                return Ok(Value::Null);
            }
            _ => return Err(unknown(method)),
        }
        Ok(self.status(&mut self.lock()))
    }

    fn call_files(&self, caller: Caller, method: &str, params: Value) -> Result<Value> {
        match method {
            "audit.list" => {
                #[derive(Deserialize)]
                struct P {
                    limit: Option<usize>,
                    before: Option<i64>,
                    agent: Option<Uuid>,
                }
                let p: P = args(params)?;
                let limit = p.limit.unwrap_or(100).min(1000);
                Ok(serde_json::to_value(self.lock().open()?.audit.list(limit, p.before, p.agent)?)?)
            }
            "audit.verify" => {
                let (count, ok) = self.lock().open()?.audit.verify()?;
                Ok(json!({ "ok": ok, "count": count }))
            }
            "audit.export" => {
                #[derive(Deserialize)]
                struct P {
                    path: PathBuf,
                    format: String,
                }
                let p: P = args(params)?;
                let mut g = self.lock();
                let rows = g.open()?.audit.list(usize::MAX, None, None)?;
                let data = match p.format.as_str() {
                    "json" => serde_json::to_vec_pretty(&rows)?,
                    "csv" => audit_csv(&rows).into_bytes(),
                    _ => return Err(ApiError::invalid("формат журнала: csv или json")),
                };
                write_file_atomic(&p.path, &data)?;
                self.log(&mut g, event(caller, "export_audit", p.path.display().to_string()))?;
                Ok(json!({ "count": rows.len() }))
            }
            "sync.conflicts" => {
                let mut g = self.lock();
                let files = sync::conflicts(g.open()?.vault.path())?;
                Ok(json!(files.iter().filter_map(|p| file_info(p)).collect::<Vec<_>>()))
            }
            "sync.preview" | "sync.merge" => {
                let p: PathArg = args(params)?;
                let mut g = self.lock();
                let o = g.open()?;
                let theirs = o.vault.read_with_same_key(&p.path)?;
                if method == "sync.preview" {
                    return Ok(serde_json::to_value(sync::preview(o.vault.database(), &theirs))?);
                }
                let changed = o.mutate(|v| sync::merge(v, &theirs))?;
                // Конфликтный файл не удаляется, а откладывается рядом с резервными копиями.
                if sync::conflicts(o.vault.path())?.contains(&p.path) {
                    let dir = o.vault.backup_dir();
                    std::fs::create_dir_all(&dir)?;
                    std::fs::rename(&p.path, dir.join(format!("{}.merged", file_name(&p.path))))?;
                }
                self.log(&mut g, event(caller, "sync_merge", format!("изменений: {changed}")))?;
                self.emit("entries");
                Ok(json!({ "changed": changed }))
            }
            "backup.list" => {
                let mut g = self.lock();
                let folder = g.store.local.settings.backup_folder.clone();
                let o = g.open()?;
                let mut files = o.vault.list_backups()?;
                files.extend(folder.iter().flat_map(|f| backups(Path::new(f), &backup_name(&o.vault))));
                Ok(json!(files.iter().filter_map(|p| file_info(p)).collect::<Vec<_>>()))
            }
            "backup.run" => {
                #[derive(Deserialize)]
                struct P {
                    folder: Option<String>,
                }
                let p: P = args(params)?;
                let mut g = self.lock();
                let s = g.store.local.settings.clone();
                let folder = p.folder.or(s.backup_folder).ok_or_else(|| ApiError::invalid("не выбрана папка для копий"))?;
                Ok(json!({ "path": self.backup(&mut g, &folder, s.backup_keep as usize)? }))
            }
            "backup.verify" => {
                #[derive(Deserialize)]
                struct P {
                    path: PathBuf,
                    password: Option<Zeroizing<String>>,
                }
                let p: P = args(params)?;
                let n = match p.password.filter(|p| !p.is_empty()) {
                    Some(pw) => Database::parse(&std::fs::read(&p.path)?, DatabaseKey::new().with_password(&pw))
                        .map_err(|_| ApiError::new("wrong_key", "копия не открывается этим паролем"))?
                        .num_entries(),
                    None => self.lock().open()?.vault.read_with_same_key(&p.path)?.num_entries(),
                };
                Ok(json!({ "entries": n }))
            }
            _ => Err(unknown(method)),
        }
    }

    fn call_misc(self: &Arc<Self>, caller: Caller, method: &str, params: Value) -> Result<Value> {
        match method {
            "status" => Ok(self.status(&mut self.lock())),
            "activity" => Ok(Value::Null),
            // Значения, которых нет в записях: токен агента, сгенерированный пароль, публичный ключ.
            "clipboard.copy" => {
                #[derive(Deserialize)]
                struct P {
                    value: Zeroizing<String>,
                }
                let p: P = args(params)?;
                let seconds = self.settings().clipboard_seconds;
                self.host.copy_secret(&p.value, seconds)?;
                Ok(json!({ "clears_in": seconds }))
            }
            // Код 2FA: секрет не покидает ядро. Интерфейс опрашивает метод раз в секунду, поэтому без записи в журнал.
            "totp.code" => {
                let p: Id = args(params)?;
                let mut g = self.lock();
                let secret = g.open()?.vault.secret(p.id, totp::FIELD)?;
                let totp = Totp::parse(&secret).map_err(|e| ApiError::invalid(e.0))?;
                Ok(serde_json::to_value(totp.now())?)
            }
            // Проверка ссылки или секрета до сохранения: показывает код, чтобы сверить с сайтом.
            "totp.preview" => {
                #[derive(Deserialize)]
                struct P {
                    value: Zeroizing<String>,
                }
                let p: P = args(params)?;
                let totp = Totp::parse(&p.value).map_err(|e| ApiError::invalid(e.0))?;
                let mut out = serde_json::to_value(totp.now())?;
                out["issuer"] = json!(totp.issuer);
                out["label"] = json!(totp.label);
                out["algorithm"] = json!(totp.algorithm);
                Ok(out)
            }
            "quick_search" => {
                self.host.show();
                self.emit("quick_search");
                Ok(Value::Null)
            }
            "ansible.inventory" => {
                #[derive(Deserialize)]
                struct P {
                    group: Option<String>,
                }
                let p: P = args(params)?;
                let mut g = self.lock();
                let inv = inventory::build(&g.open()?.vault, p.group.as_deref())?;
                let count = inv["all"]["hosts"].as_array().map_or(0, Vec::len);
                let mut ev = event(caller, "inventory", format!("хостов: {count}"));
                if caller == Caller::Cli {
                    ev.actor = "ansible".into();
                }
                self.log(&mut g, ev)?;
                Ok(inv)
            }
            "ansible.preview" => {
                let inv = inventory::build(&self.lock().open()?.vault, None)?;
                let command = "ansible-playbook -i arsenal.yml playbook.yml";
                Ok(json!({ "yaml": inventory::to_yaml(&inv), "command": command }))
            }
            "health.report" => Ok(serde_json::to_value(health::report(&self.lock().open()?.vault))?),
            "settings.get" => Ok(serde_json::to_value(self.settings())?),
            "settings.set" => {
                let old = self.settings();
                self.lock().store.update(params)?;
                let new = self.settings();
                if old.quick_unlock && !new.quick_unlock {
                    let recent = self.lock().store.local.recent.clone();
                    recent.iter().for_each(|p| self.host.quick_delete(Path::new(p)));
                }
                if (old.mcp_enabled, old.mcp_port) != (new.mcp_enabled, new.mcp_port) {
                    self.restart_mcp()?;
                }
                self.host.settings_changed(&new)?;
                self.emit("status");
                Ok(serde_json::to_value(new)?)
            }
            "terminals.list" => Ok(serde_json::to_value(self.host.terminals())?),
            _ => Err(unknown(method)),
        }
    }
}

fn kdf_view(k: &arsenal_core::keepass::config::KdfConfig) -> Value {
    use arsenal_core::keepass::config::KdfConfig::*;
    match k {
        Argon2 { iterations, memory, parallelism, .. } | Argon2id { iterations, memory, parallelism, .. } => {
            json!({ "memory_mib": memory / 1024 / 1024, "iterations": iterations, "parallelism": parallelism })
        }
        _ => Value::Null,
    }
}

/// Есть ли маршрут во внешнюю сеть. UDP connect только выбирает маршрут, пакеты не отправляются.
fn network_present() -> bool {
    std::net::UdpSocket::bind(("0.0.0.0", 0)).and_then(|s| s.connect(("192.0.2.1", 9))).is_ok()
}

pub(crate) fn unknown(method: &str) -> ApiError {
    ApiError::invalid(format!("неизвестный метод: {method}"))
}

pub(crate) fn resolve(vault: &Vault, r: &Ref) -> Result<EntryView> {
    if let Some(id) = r.id.as_deref().or(r.name.as_deref()).and_then(|s| s.parse().ok()) {
        return Ok(vault.entry(id)?);
    }
    let name = r.name.as_deref().or(r.id.as_deref()).ok_or_else(|| ApiError::invalid("нужно имя или id записи"))?;
    // Названия, отличающиеся только регистром, считаются одинаковыми: иначе импортированная запись
    // `postgres-prod` молча перекрыла бы `Postgres-Prod` в сценариях Ansible.
    let mut found: Vec<EntryView> =
        vault.entries().into_iter().filter(|e| !e.trashed && e.title.to_lowercase() == name.to_lowercase()).collect();
    match found.len() {
        0 => Err(ApiError::not_found()),
        1 => Ok(found.remove(0)),
        _ => Err(ApiError::invalid("записей с таким именем несколько, укажите id")),
    }
}

fn file_info(p: &Path) -> Option<Value> {
    let m = p.metadata().ok()?;
    let t: DateTime<Utc> = m.modified().ok()?.into();
    Some(json!({ "path": p, "modified": t, "size": m.len() }))
}

/// Копии от новых к старым. Имя проверяется точно, чтобы ротация никогда не удалила посторонний файл.
fn backups(dir: &Path, name: &str) -> Vec<PathBuf> {
    let prefix = format!("{name}-");
    let ours = |p: &PathBuf| {
        let n = p.file_name().unwrap_or_default().to_string_lossy();
        n.strip_prefix(&prefix).and_then(|r| r.strip_suffix("Z.kdbx")).is_some_and(|s| {
            s.len() == 18 && s.bytes().enumerate().all(|(i, b)| if i == 8 { b == b'T' } else { b.is_ascii_digit() })
        })
    };
    let files = std::fs::read_dir(dir).into_iter().flatten().filter_map(|e| e.ok().map(|e| e.path()));
    let mut out: Vec<PathBuf> = files.filter(ours).collect();
    out.sort();
    out.reverse();
    out
}

fn newest_backup(dir: &Path, name: &str) -> Option<SystemTime> {
    backups(dir, name).first()?.metadata().ok()?.modified().ok()
}

fn audit_csv(rows: &[crate::audit::Row]) -> String {
    let cell = |s: &str| {
        // Таблицы выполняют ячейки, начинающиеся с этих символов, как формулы.
        let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{s}") } else { s.to_owned() };
        format!("\"{}\"", s.replace('"', "\"\""))
    };
    let mut out = String::from("seq,time,actor,action,entry,detail,outcome,approved\r\n");
    for r in rows {
        let e = &r.event;
        let approved = e.approved.map(|a| a.to_string()).unwrap_or_default();
        let title = e.entry_title.clone().unwrap_or_default();
        let cells = [&e.actor, &e.action, &title, &e.detail, &e.outcome, &approved].map(|s| cell(s));
        out += &format!("{},{},{}\r\n", r.seq, r.time.to_rfc3339(), cells.join(","));
    }
    out
}
