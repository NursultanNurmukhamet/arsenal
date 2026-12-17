//! Агенты ИИ: выдача токенов, подтверждения, выполнение операций от их имени.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

use arsenal_core::{
    model::{EntryView, Kind},
    vault::Vault,
    vault::write_file_atomic,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{oneshot, watch};
use uuid::Uuid;

use crate::{
    app::{App, Caller, Open, args, event, unknown},
    audit::Event,
    error::{ApiError, Result},
    policy::{self, Agent, Operation, RateLimiter, Scope},
    ssh, webauth,
};
use arsenal_core::totp::Totp;

const APPROVAL_SECS: i64 = 120;
const MAX_COMMAND: usize = 8 * 1024;
const MAX_PENDING: usize = 20;
/// Методы командной строки, которые выдают секреты или пользуются ключами, и как их назвать владельцу.
const CLI_SECRETS: &[(&str, &str)] = &[
    ("entries.secret", "Прочитать секрет записи"),
    ("ssh.load_key", "Загрузить ключ в ssh-agent"),
    ("ssh.command", "Подключение по SSH"),
    ("export.run", "Экспорт хранилища"),
];
/// Что остаётся при выключенном канале: узнать состояние, заблокировать, остановить агентов.
const CLI_ALWAYS: &[&str] = &["status", "vault.lock", "agents.emergency_stop"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Once,
    Session,
    Deny,
}

#[derive(Debug, Clone, Serialize)]
pub struct Approval {
    pub id: Uuid,
    pub agent: Option<Uuid>,
    pub agent_name: String,
    pub entry: Option<Uuid>,
    pub entry_title: String,
    pub env: String,
    pub operation: &'static str,
    pub detail: String,
    pub dangerous: bool,
    pub allow_session: bool,
    pub created: DateTime<Utc>,
    pub expires: DateTime<Utc>,
}

/// Состояние в памяти. Полностью сбрасывается при блокировке и аварийном стопе.
pub(crate) struct AgentRuntime {
    pending: HashMap<Uuid, (Approval, oneshot::Sender<Decision>)>,
    granted: HashSet<(Uuid, Uuid, String)>,
    rate: RateLimiter,
    /// Новое значение обрывает все выполняющиеся операции агентов.
    stop: watch::Sender<u64>,
}

impl Default for AgentRuntime {
    fn default() -> Self {
        Self { pending: HashMap::new(), granted: HashSet::new(), rate: RateLimiter::default(), stop: watch::channel(0).0 }
    }
}

impl AgentRuntime {
    pub fn stop_all(&mut self) {
        // Отброшенный отправитель означает отказ.
        self.pending.clear();
        self.granted.clear();
        self.stop.send_modify(|n| *n += 1);
    }

    fn forget(&mut self, agent: Uuid) {
        self.pending.retain(|_, (a, _)| a.agent != Some(agent));
        self.granted.retain(|g| g.0 != agent);
        self.stop.send_modify(|n| *n += 1);
    }
}

/// Убирает запрос подтверждения, если ожидающая операция прервана.
struct PendingGuard<'a>(&'a App, Uuid);

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        if self.0.lock().agents.pending.remove(&self.1).is_some() {
            self.0.emit("approvals");
        }
    }
}

fn agent_view(g: &crate::app::Inner, a: &Agent) -> Value {
    let waiting = g.agents.pending.values().any(|(p, _)| p.agent == Some(a.id));
    let state = if a.revoked {
        "revoked"
    } else if a.expires <= Utc::now() {
        "expired"
    } else if waiting {
        "waiting"
    } else {
        "active"
    };
    json!({
        "id": a.id, "name": a.name, "description": a.description, "state": state, "created": a.created,
        "expires": a.expires, "requests": a.requests, "read_only": a.read_only, "scope": a.scope,
        "operations": a.operations, "per_minute": a.per_minute, "max_output": a.max_output, "timeout_secs": a.timeout_secs,
    })
}

/// Запись входит в область токена: напрямую, по метке или по группе вместе с вложенными.
fn in_scope(vault: &Vault, scope: &Scope, e: &EntryView) -> bool {
    if e.trashed {
        return false;
    }
    if scope.ids.contains(&e.id) || e.tags.iter().any(|t| scope.tags.contains(t)) {
        return true;
    }
    let parents: HashMap<Uuid, Option<Uuid>> = vault.groups().iter().map(|g| (g.id, g.parent)).collect();
    let mut next = Some(e.group);
    while let Some(g) = next {
        if scope.groups.contains(&g) {
            return true;
        }
        next = parents.get(&g).copied().flatten();
    }
    false
}

/// Значение уровня задаёт владелец в записи. Всё незнакомое считается самым строгим.
fn level(e: &EntryView) -> &str {
    match e.attrs.get("ai").map(String::as_str) {
        Some(l @ ("auto" | "session")) => l,
        _ => "always",
    }
}

#[derive(Debug, PartialEq)]
enum Gate {
    Allow,
    Ask { allow_session: bool },
    Refuse(&'static str),
}

/// Решение по команде без участия пользователя (3.5.4, 3.5.5).
fn gate(level: &str, read_only: bool, listed: bool, dangerous: bool, granted: bool) -> Gate {
    if read_only && !listed {
        return Gate::Refuse("режим «только чтение»: команды нет в белом списке");
    }
    // Явное правило владельца важнее шаблонов, которые лишь усиливают подтверждение незнакомых команд.
    if dangerous && !listed {
        return Gate::Ask { allow_session: false };
    }
    match level {
        "auto" if listed || granted => Gate::Allow,
        "auto" => Gate::Ask { allow_session: true },
        "session" if granted => Gate::Allow,
        "session" => Gate::Ask { allow_session: true },
        _ => Gate::Ask { allow_session: false },
    }
}

impl App {
    pub(crate) async fn call_agents(self: &Arc<Self>, method: &str, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct Create {
            name: String,
            #[serde(default)]
            description: String,
            minutes: i64,
            scope: Scope,
            operations: Vec<Operation>,
            #[serde(default)]
            read_only: bool,
            per_minute: u32,
            max_output: usize,
            timeout_secs: u64,
        }
        #[derive(Deserialize)]
        struct Update {
            id: Uuid,
            scope: Option<Scope>,
            operations: Option<Vec<Operation>>,
            read_only: Option<bool>,
            minutes: Option<i64>,
        }
        match method {
            "agents.list" => {
                let mut g = self.lock();
                let agents = g.open()?.state.policy.agents.clone();
                Ok(json!(agents.iter().rev().map(|a| agent_view(&g, a)).collect::<Vec<_>>()))
            }
            "agents.create" => {
                let p: Create = args(params)?;
                if p.name.trim().is_empty() || p.name.len() > 100 || p.description.len() > 1000 {
                    return Err(ApiError::invalid("укажите название агента (до 100 символов)"));
                }
                if !(1..=600).contains(&p.per_minute)
                    || !(256..=1024 * 1024).contains(&p.max_output)
                    || !(1..=3600).contains(&p.timeout_secs)
                {
                    return Err(ApiError::invalid("лимиты агента вне допустимых границ"));
                }
                let (token, token_hash) = policy::new_token();
                let agent = Agent {
                    id: Uuid::new_v4(),
                    name: p.name.trim().to_owned(),
                    description: p.description,
                    created: Utc::now(),
                    expires: policy::expiry(p.minutes)?,
                    revoked: false,
                    requests: 0,
                    read_only: p.read_only,
                    scope: p.scope,
                    operations: p.operations,
                    per_minute: p.per_minute,
                    max_output: p.max_output,
                    timeout_secs: p.timeout_secs,
                    token_hash,
                };
                let mut g = self.lock();
                let port = g.store.local.settings.mcp_port;
                let o = g.open()?;
                o.state.policy.agents.push(agent.clone());
                o.save_policy().inspect_err(|_| drop(o.state.policy.agents.pop()))?;
                let mut ev = event(Caller::Ui, "agent_create", &agent.name);
                ev.agent = Some(agent.id);
                self.log(&mut g, ev)?;
                let view = agent_view(&g, &agent);
                drop(g);
                self.emit("agents");
                let config = json!({ "mcpServers": { "arsenal": {
                    "type": "http", "url": format!("http://127.0.0.1:{port}/mcp"),
                    "headers": { "Authorization": format!("Bearer {}", token.as_str()) },
                } } });
                Ok(json!({ "agent": view, "token": token.as_str(), "config": serde_json::to_string_pretty(&config)? }))
            }
            "agents.revoke" | "agents.extend" | "agents.update" => {
                let p: Update = args(params)?;
                let mut g = self.lock();
                let o = g.open()?;
                let i = o.state.policy.agents.iter().position(|a| a.id == p.id).ok_or_else(ApiError::not_found)?;
                let before = o.state.policy.agents[i].clone();
                let a = &mut o.state.policy.agents[i];
                let action = match method {
                    "agents.revoke" => {
                        a.revoked = true;
                        "agent_revoke"
                    }
                    _ if a.revoked => return Err(ApiError::invalid("токен отозван, создайте новый")),
                    "agents.extend" => {
                        a.expires = policy::expiry(p.minutes.unwrap_or(0))?;
                        "agent_extend"
                    }
                    _ => {
                        a.scope = p.scope.unwrap_or_else(|| a.scope.clone());
                        a.operations = p.operations.unwrap_or_else(|| a.operations.clone());
                        a.read_only = p.read_only.unwrap_or(a.read_only);
                        "agent_update"
                    }
                };
                let after = a.clone();
                if let Err(e) = o.save_policy() {
                    // Отзыв действует в памяти, даже если диск недоступен.
                    if action != "agent_revoke" {
                        o.state.policy.agents[i] = before;
                    }
                    g.agents.forget(p.id);
                    return Err(e);
                }
                if action != "agent_extend" {
                    g.agents.forget(p.id);
                }
                let mut ev = event(Caller::Ui, action, &after.name);
                ev.agent = Some(p.id);
                self.log(&mut g, ev)?;
                let view = agent_view(&g, &after);
                drop(g);
                self.emit("agents");
                Ok(view)
            }
            "agents.emergency_stop" => {
                self.emergency_stop()?;
                Ok(self.status(&mut self.lock()))
            }
            "agents.approvals" => {
                let g = self.lock();
                let mut list: Vec<&Approval> = g.agents.pending.values().map(|(a, _)| a).collect();
                list.sort_by_key(|a| a.created);
                Ok(serde_json::to_value(list)?)
            }
            "agents.decide" => {
                #[derive(Deserialize)]
                struct P {
                    id: Uuid,
                    decision: Decision,
                }
                let p: P = args(params)?;
                let found = self.lock().agents.pending.remove(&p.id);
                let (a, tx) = found.ok_or_else(|| ApiError::new("not_found", "запрос уже закрыт"))?;
                let ok = p.decision != Decision::Session || a.allow_session;
                let _ = tx.send(if ok { p.decision } else { Decision::Deny });
                self.emit("approvals");
                ok.then_some(Value::Null).ok_or_else(|| ApiError::invalid("эту операцию нельзя разрешить на сессию"))
            }
            "agents.whitelist" => Ok(json!(self.lock().open()?.state.policy.whitelist)),
            "agents.set_whitelist" => {
                #[derive(Deserialize)]
                struct P {
                    rules: Vec<String>,
                }
                let p: P = args(params)?;
                let mut rules =
                    p.rules.iter().filter(|r| !r.trim().is_empty()).map(|r| policy::check_rule(r)).collect::<Result<Vec<_>>>()?;
                rules.dedup();
                let mut g = self.lock();
                let o = g.open()?;
                let old = std::mem::replace(&mut o.state.policy.whitelist, rules.clone());
                if let Err(e) = o.save_policy() {
                    o.state.policy.whitelist = old;
                    return Err(e);
                }
                self.log(&mut g, event(Caller::Ui, "whitelist", format!("правил: {}", rules.len())))?;
                Ok(json!(rules))
            }
            _ => Err(unknown(method)),
        }
    }

    /// Отзывает все токены, обрывает операции и удаляет ключи из агента (3.5.9).
    pub fn emergency_stop(&self) -> Result<()> {
        let mut g = self.lock();
        self.ssh_agent.ring.clear();
        g.agents.stop_all();
        // Токены зашифрованы вместе с хранилищами: в остальных отзыв выполнится при разблокировке.
        let marked = write_file_atomic(&self.stop_marker(), Utc::now().to_rfc3339().as_bytes());
        let mut result = marked.map_err(ApiError::from);
        if let Some(o) = g.open.as_mut() {
            o.state.policy.agents.iter_mut().for_each(|a| a.revoked = true);
            let saved = o.save_policy();
            let _ = o.audit.append(event(Caller::Ui, "emergency_stop", ""));
            result = result.and(saved);
        }
        drop(g);
        for e in ["agents", "approvals", "status", "audit"] {
            self.emit(e);
        }
        result
    }

    pub fn pending_approvals(&self) -> usize {
        self.lock().agents.pending.len()
    }

    async fn ask(&self, mut a: Approval) -> Decision {
        let (tx, rx) = oneshot::channel();
        let id = a.id;
        {
            let mut g = self.lock();
            if g.agents.pending.len() >= MAX_PENDING {
                return Decision::Deny;
            }
            a.detail = a.detail.chars().take(MAX_COMMAND).collect();
            g.agents.pending.insert(id, (a.clone(), tx));
        }
        let _guard = PendingGuard(self, id);
        self.emit("approvals");
        self.host.notify(&format!("{} запрашивает доступ", a.agent_name), &format!("{}: {}", a.entry_title, a.detail));
        self.host.attention();
        let wait = Duration::from_secs(APPROVAL_SECS as u64);
        match tokio::time::timeout(wait, rx).await {
            Ok(Ok(d)) => d,
            _ => Decision::Deny,
        }
    }

    /// Канал командной строки открыт любой программе этого пользователя. Поэтому секреты и ключи через него
    /// выдаются после подтверждения в приложении: один раз или до блокировки. Канал можно выключить совсем.
    pub(crate) async fn cli_gate(&self, method: &str, params: &Value) -> Result<()> {
        if CLI_ALWAYS.contains(&method) {
            return Ok(());
        }
        match self.settings().cli_access.as_str() {
            "allow" => return Ok(()),
            "off" => return Err(ApiError::denied("доступ из командной строки выключен в настройках Arsenal")),
            _ => {}
        }
        let Some((_, what)) = CLI_SECRETS.iter().find(|(m, _)| *m == method) else { return Ok(()) };
        let grant = (Uuid::nil(), Uuid::nil(), "cli".to_owned());
        {
            let mut g = self.lock();
            g.open()?;
            if g.agents.granted.contains(&grant) {
                return Ok(());
            }
        }
        let target = ["name", "id", "format"].iter().find_map(|k| params.get(k)?.as_str()).unwrap_or("");
        let detail = if target.is_empty() { (*what).to_owned() } else { format!("{what}: {target}") };
        let now = Utc::now();
        let approval = Approval {
            id: Uuid::new_v4(),
            agent: None,
            agent_name: "CLI".into(),
            entry: None,
            entry_title: String::new(),
            env: String::new(),
            operation: "cli_access",
            detail: detail.clone(),
            dangerous: false,
            allow_session: true,
            created: now,
            expires: now + chrono::Duration::seconds(APPROVAL_SECS),
        };
        let answer = self.ask(approval).await;
        let mut g = self.lock();
        let mut ev = event(Caller::Cli, "cli_access", detail);
        ev.approved = Some(answer != Decision::Deny);
        ev.outcome = if answer == Decision::Deny { "denied" } else { "ok" }.into();
        self.log(&mut g, ev)?;
        match answer {
            Decision::Deny => Err(ApiError::denied("владелец не подтвердил доступ из командной строки")),
            Decision::Session => {
                g.agents.granted.insert(grant);
                Ok(())
            }
            Decision::Once => Ok(()),
        }
    }

    /// Подтверждение использования ключа из ssh-agent, если оно включено в настройках.
    /// «На сессию» разрешает этот ключ до блокировки: иначе Ansible на десятки серверов спрашивал бы каждый раз.
    pub(crate) async fn confirm_key_use(&self, key: String) -> bool {
        if !self.settings().confirm_key_use {
            return true;
        }
        let grant = (Uuid::nil(), Uuid::nil(), format!("key_use\0{key}"));
        if self.lock().agents.granted.contains(&grant) {
            return true;
        }
        let now = Utc::now();
        let approval = Approval {
            id: Uuid::new_v4(),
            agent: None,
            agent_name: "ssh-agent".into(),
            entry: None,
            entry_title: key.clone(),
            env: String::new(),
            operation: "key_use",
            detail: "Программа просит подписать вход этим ключом".into(),
            dangerous: false,
            allow_session: true,
            created: now,
            expires: now + chrono::Duration::seconds(APPROVAL_SECS),
        };
        let answer = self.ask(approval).await;
        let ok = answer != Decision::Deny;
        let mut g = self.lock();
        if answer == Decision::Session {
            g.agents.granted.insert(grant);
        }
        let mut ev = event(Caller::Ui, "key_use", key);
        ev.approved = Some(ok);
        ev.outcome = if ok { "ok" } else { "denied" }.into();
        self.log(&mut g, ev).is_ok() && ok
    }

    /// Проверяет токен и лимит запросов, увеличивает счётчик.
    pub(crate) fn agent_login(&self, token: &str) -> Result<Agent> {
        let mut g = self.lock();
        let o = g.open()?;
        let agent = o
            .state
            .policy
            .authenticate(token)
            .cloned()
            .ok_or_else(|| ApiError::new("unauthorized", "токен недействителен, истёк или отозван"))?;
        if !g.agents.rate.allow(agent.id, agent.per_minute) {
            return Err(ApiError::new("throttled", "превышен лимит запросов в минуту"));
        }
        let o = g.open()?;
        if let Some(a) = o.state.policy.agents.iter_mut().find(|a| a.id == agent.id) {
            a.requests += 1;
        }
        let _ = o.save_state();
        drop(g);
        self.emit("agents");
        Ok(agent)
    }

    fn agent_log(
        &self,
        agent: &Agent,
        action: &str,
        e: Option<&EntryView>,
        detail: &str,
        outcome: &str,
        approved: Option<bool>,
    ) -> Result<()> {
        let mut g = self.lock();
        // Команда могла содержать секрет, который агент получил раньше.
        let detail = policy::mask(detail, &ssh::secret_values(&g.open()?.vault));
        self.log(
            &mut g,
            Event {
                actor: agent.name.clone(),
                action: action.into(),
                entry: e.map(|e| e.id),
                entry_title: e.map(|e| e.title.clone()),
                detail,
                outcome: outcome.into(),
                approved,
                agent: Some(agent.id),
            },
        )
    }

    /// Выполняет инструмент MCP. Операция обрывается при отзыве токена, блокировке и аварийном стопе.
    pub(crate) async fn agent_tool(&self, agent: Agent, name: &str, params: Value) -> Result<String> {
        let mut stop = self.lock().agents.stop.subscribe();
        let id = agent.id;
        let work = self.agent_tool_inner(agent, name, params);
        tokio::pin!(work);
        loop {
            tokio::select! {
                r = &mut work => return r,
                _ = stop.changed() => {
                    let alive = self.lock().open.as_ref().is_some_and(|o| o.state.policy.agents.iter().any(|a| a.id == id && a.usable()));
                    if !alive {
                        return Err(ApiError::denied("доступ отозван владельцем"));
                    }
                }
            }
        }
    }

    async fn agent_tool_inner(&self, agent: Agent, name: &str, params: Value) -> Result<String> {
        let need = |op: Operation| {
            agent.operations.contains(&op).then_some(()).ok_or_else(|| ApiError::denied("операция не разрешена этому агенту"))
        };
        let visible = |o: &Open| -> Vec<EntryView> {
            o.vault.entries().into_iter().filter(|e| in_scope(&o.vault, &agent.scope, e)).collect()
        };
        // Запись вне области отвечает так же, как несуществующая.
        let find = |who: &str| -> Result<EntryView> {
            let mut g = self.lock();
            let all = visible(g.open()?);
            let by_id = who.parse::<Uuid>().ok();
            let mut found: Vec<EntryView> =
                all.into_iter().filter(|e| Some(e.id) == by_id || e.title.eq_ignore_ascii_case(who)).collect();
            match found.len() {
                1 => Ok(found.remove(0)),
                0 => Err(ApiError::not_found()),
                _ => Err(ApiError::invalid("имя неоднозначно, используйте id")),
            }
        };
        match name {
            "list_servers" => {
                need(Operation::List)?;
                let list: Vec<Value> = visible(self.lock().open()?)
                    .iter()
                    .filter(|e| e.kind == Kind::Server)
                    .map(|e| json!({ "id": e.id, "name": e.title, "env": e.attrs.get("env"), "tags": e.tags }))
                    .collect();
                self.agent_log(&agent, "list", None, &format!("серверов: {}", list.len()), "ok", None)?;
                Ok(serde_json::to_string_pretty(&list)?)
            }
            "run_command" => {
                need(Operation::Exec)?;
                #[derive(Deserialize)]
                struct P {
                    server: String,
                    command: String,
                }
                let p: P = args(params)?;
                let command = p.command.trim();
                // Управляющие и невидимые символы могли бы показать владельцу не ту команду, что будет выполнена.
                if command.is_empty() || command.len() > MAX_COMMAND || command.chars().any(hidden) {
                    return Err(ApiError::invalid("команда пустая, слишком длинная или содержит управляющие символы"));
                }
                let e = find(&p.server)?;
                if e.kind != Kind::Server {
                    return Err(ApiError::not_found());
                }
                let approved = self.authorize(&agent, &e, "exec", command).await?;
                // Журнал пишется до выполнения: без записи в журнале команда не запускается.
                self.agent_log(&agent, "exec", Some(&e), command, "started", approved)?;
                let (target, keys, secrets) = {
                    let mut g = self.lock();
                    let o = g.open()?;
                    let t = ssh::target(&o.vault, e.id)?;
                    let keys = ssh::load_keys(&o.vault, &t.keys)?;
                    o.touch(e.id);
                    (t, keys, ssh::secret_values(&o.vault))
                };
                let options = ssh::ExecOptions { max_output: agent.max_output, timeout: Duration::from_secs(agent.timeout_secs) };
                let result = ssh::exec(&target, keys, command, None, &options).await;
                let out = match result {
                    Ok(o) => o,
                    Err(err) => {
                        self.agent_log(&agent, "exec", Some(&e), command, "error", approved)?;
                        return Err(err);
                    }
                };
                let outcome = match (out.timed_out, out.status) {
                    (true, _) => "timeout".to_owned(),
                    (_, Some(0)) => "ok".to_owned(),
                    (_, Some(c)) => format!("exit {c}"),
                    _ => "truncated".to_owned(),
                };
                self.agent_log(&agent, "exec", Some(&e), command, &outcome, approved)?;
                let mut text = cut(policy::mask(&out.text, &secrets), agent.max_output, out.truncated);
                if out.timed_out {
                    text += "\n[прервано: превышено время выполнения]";
                }
                Ok(json!({ "exit_code": out.status, "output": text }).to_string())
            }
            "sign_data" => {
                need(Operation::Sign)?;
                #[derive(Deserialize)]
                struct P {
                    key: String,
                    namespace: String,
                    data: String,
                }
                let p: P = args(params)?;
                let e = find(&p.key)?;
                let allowed = e.attrs.get("ai_sign_namespace").is_some_and(|n| !n.is_empty() && *n == p.namespace);
                if e.kind != Kind::SshKey || !allowed || !switch_on(&e, "ai_sign_until") {
                    return Err(ApiError::denied("владелец не разрешил подпись этим ключом с таким назначением"));
                }
                let approved = self.authorize(&agent, &e, "sign", &sign_detail(&p.namespace, &p.data)).await?;
                let key = ssh::load_key(&self.lock().open()?.vault, e.id)?.0;
                self.agent_log(&agent, "sign", Some(&e), &p.namespace, "ok", approved)?;
                // Формат SSHSIG начинается с собственной метки и не может быть принят за вход по SSH.
                let sig = key
                    .sign(&p.namespace, ssh_key::HashAlg::Sha512, p.data.as_bytes())
                    .and_then(|s| s.to_pem(ssh_key::LineEnding::LF))
                    .map_err(|e| ApiError::internal(format!("подпись не создана: {e}")))?;
                Ok(sig)
            }
            "get_secret" => {
                need(Operation::Secret)?;
                #[derive(Deserialize)]
                struct P {
                    entry: String,
                    field: String,
                }
                let p: P = args(params)?;
                let e = find(&p.entry)?;
                if !switch_on(&e, "ai_secret_until")
                    || p.field == arsenal_core::model::S_PRIVATE_KEY
                    || !field_allowed(&e, &p.field)
                {
                    return Err(ApiError::denied("владелец не разрешил выдачу этого секрета"));
                }
                let approved = self.authorize(&agent, &e, "secret", &p.field).await?;
                let value = self.lock().open()?.vault.secret(e.id, &p.field)?;
                self.agent_log(&agent, "secret", Some(&e), &p.field, "ok", approved)?;
                Ok(value.as_str().to_owned())
            }
            "list_accounts" => {
                if !agent.operations.iter().any(|o| matches!(o, Operation::Auth | Operation::Secret)) {
                    return Err(ApiError::denied("операция не разрешена этому агенту"));
                }
                let list: Vec<Value> = visible(self.lock().open()?)
                    .iter()
                    .filter_map(|e| {
                        let can = grants(e, &agent.operations);
                        (!can.is_empty()).then(|| {
                            json!({ "id": e.id, "name": e.title, "url": webauth_url(e), "username": e.username, "allowed": can })
                        })
                    })
                    .collect();
                self.agent_log(&agent, "list", None, &format!("учётных записей: {}", list.len()), "ok", None)?;
                Ok(serde_json::to_string_pretty(&list)?)
            }
            "http_request" => {
                need(Operation::Auth)?;
                #[derive(Deserialize)]
                struct P {
                    account: String,
                    method: String,
                    path: String,
                    #[serde(default)]
                    headers: std::collections::BTreeMap<String, String>,
                    body: Option<String>,
                }
                let p: P = args(params)?;
                let e = find(&p.account)?;
                if !switch_on(&e, "ai_auth_until") {
                    return Err(ApiError::denied("владелец не разрешил вход в этот сервис"));
                }
                let scheme = webauth::Scheme::of(&e)?;
                let req = webauth::build(&e, &p.method, &p.path, &p.headers, p.body)?;
                let detail = req.detail();
                let approved = self.authorize_http(&agent, &e, &req).await?;
                self.agent_log(&agent, "auth", Some(&e), &detail, "started", approved)?;
                let (auth, secrets) = {
                    let mut g = self.lock();
                    let o = g.open()?;
                    let secret = o.vault.secret(e.id, &scheme.field(&e))?;
                    o.touch(e.id);
                    let auth = scheme.header(&e.username, &secret);
                    let mut secrets = ssh::secret_values(&o.vault);
                    // Сервис может вернуть заголовок входа: base64 от «логин:пароль» тоже скрывается.
                    secrets.push(auth.1.clone());
                    if let Some((_, token)) = auth.1.split_once(' ') {
                        secrets.push(zeroize::Zeroizing::new(token.to_owned()));
                    }
                    (auth, secrets)
                };
                let timeout = Duration::from_secs(agent.timeout_secs);
                let margin = policy::mask_margin(&secrets);
                let r = match webauth::send(&req, auth, timeout, agent.max_output, margin).await {
                    Ok(r) => r,
                    Err(err) => {
                        self.agent_log(&agent, "auth", Some(&e), &detail, "error", approved)?;
                        return Err(err);
                    }
                };
                self.agent_log(&agent, "auth", Some(&e), &detail, &format!("http {}", r.status), approved)?;
                // Сначала маскирование, потом обрезка: иначе половина секрета на границе прошла бы как есть.
                let mut body = webauth::clip(policy::mask(&r.body, &secrets), agent.max_output, margin, r.overflow);
                if r.truncated {
                    body += "\n[обрезано: превышен размер вывода]";
                }
                Ok(json!({
                    "status": r.status,
                    "content_type": r.content_type,
                    "location": r.location.map(|l| policy::mask(&l, &secrets)),
                    "body": body,
                })
                .to_string())
            }
            // Переменные CI/CD GitLab переносятся в хранилище, минуя агента: он получает только числа.
            "import_gitlab_variables" => {
                need(Operation::Auth)?;
                #[derive(Deserialize)]
                struct P {
                    account: String,
                    project: String,
                    #[serde(default)]
                    target: String,
                }
                let p: P = args(params)?;
                let e = find(&p.account)?;
                if !switch_on(&e, "ai_auth_until") {
                    return Err(ApiError::denied("владелец не разрешил вход в этот сервис"));
                }
                if agent.read_only {
                    return Err(ApiError::denied("агент в режиме «только чтение» не добавляет записи"));
                }
                // Путь проверяется до вопроса владельцу: в окне подтверждения не должно быть произвольного текста.
                let (kind, project) = crate::transfer::gitlab_target(&p.target, &p.project)?;
                let what = if kind == "groups" { "группы" } else { "проекта" };
                let detail = format!("Перенести переменные CI/CD {what} {project} из GitLab в новые записи Arsenal");
                // Запись в хранилище подтверждается каждый раз, без разрешения «на сессию».
                let approved = self.authorize_with(&agent, &e, "import", &detail, &detail, false, true).await?;
                self.agent_log(&agent, "import", Some(&e), &detail, "started", approved)?;
                match self.import_gitlab_for_agent(&e, &p.target, &project).await {
                    Ok((short, note)) => {
                        self.agent_log(&agent, "import", Some(&e), &note, "ok", approved)?;
                        Ok(short.to_string())
                    }
                    Err(err) => {
                        self.agent_log(&agent, "import", Some(&e), &detail, "error", approved)?;
                        Err(err)
                    }
                }
            }
            "get_totp" => {
                need(Operation::Auth)?;
                #[derive(Deserialize)]
                struct P {
                    account: String,
                }
                let p: P = args(params)?;
                let e = find(&p.account)?;
                if !switch_on(&e, "ai_totp_until") || !e.secrets.iter().any(|s| s == arsenal_core::totp::FIELD) {
                    return Err(ApiError::denied("владелец не разрешил выдачу кода 2FA этой записи"));
                }
                let approved = self.authorize(&agent, &e, "totp", "").await?;
                let secret = self.lock().open()?.vault.secret(e.id, arsenal_core::totp::FIELD)?;
                let code = Totp::parse(&secret).map_err(|x| ApiError::invalid(x.0))?.now();
                self.agent_log(&agent, "totp", Some(&e), "", "ok", approved)?;
                Ok(json!({ "code": code.code, "valid_for_seconds": code.remaining }).to_string())
            }
            _ => Err(ApiError::invalid("неизвестный инструмент")),
        }
    }

    /// Запрос в сервис подтверждается как команда: GET и HEAD как из белого списка, DELETE как опасная.
    /// Владелец видит заголовки и тело; разрешение «на сеанс» действует только на точно такой же запрос.
    async fn authorize_http(&self, agent: &Agent, e: &EntryView, req: &webauth::Request) -> Result<Option<bool>> {
        self.authorize_with(agent, e, "auth", &req.detail(), &req.shown(), req.safe(), req.method == "DELETE").await
    }

    /// Возвращает `Some(true)`, если владелец подтвердил, `None`, если подтверждение не требовалось.
    async fn authorize(&self, agent: &Agent, e: &EntryView, operation: &'static str, detail: &str) -> Result<Option<bool>> {
        let (listed, dangerous) = if operation == "exec" {
            let mut g = self.lock();
            let rules = &g.open()?.state.policy.whitelist;
            (policy::whitelisted(rules, detail), policy::dangerous(detail))
        } else {
            // Подпись, секреты и коды 2FA в белый список не входят и без вопроса не выполняются.
            (false, false)
        };
        self.authorize_with(agent, e, operation, detail, detail, listed, dangerous).await
    }

    /// `detail` идёт в журнал и служит ключом разрешения на сеанс, `shown` видит владелец.
    #[allow(clippy::too_many_arguments)]
    async fn authorize_with(
        &self,
        agent: &Agent,
        e: &EntryView,
        operation: &'static str,
        detail: &str,
        shown: &str,
        listed: bool,
        dangerous: bool,
    ) -> Result<Option<bool>> {
        let grant = (agent.id, e.id, format!("{operation}\0{detail}"));
        let (decision, dangerous) = {
            let mut g = self.lock();
            let granted = g.agents.granted.contains(&grant);
            g.open()?;
            // «Только чтение» касается команд и запросов, которые что-то меняют.
            let read_only = agent.read_only && matches!(operation, "exec" | "auth");
            (gate(level(e), read_only, listed, dangerous, granted), dangerous && !listed)
        };
        let allow_session = match decision {
            Gate::Allow => return Ok(None),
            Gate::Refuse(why) => {
                self.agent_log(agent, operation, Some(e), detail, "denied", None)?;
                return Err(ApiError::denied(why));
            }
            Gate::Ask { allow_session } => allow_session,
        };
        let now = Utc::now();
        let answer = self
            .ask(Approval {
                id: Uuid::new_v4(),
                agent: Some(agent.id),
                agent_name: agent.name.clone(),
                entry: Some(e.id),
                entry_title: e.title.clone(),
                env: e.attrs.get("env").cloned().unwrap_or_default(),
                operation,
                detail: shown.to_owned(),
                dangerous,
                allow_session,
                created: now,
                expires: now + chrono::Duration::seconds(APPROVAL_SECS),
            })
            .await;
        // Пока владелец думал, токен могли отозвать, а срок истечь.
        let alive = self.lock().open()?.state.policy.agents.iter().any(|a| a.id == agent.id && a.usable());
        if answer == Decision::Deny || !alive {
            self.agent_log(agent, operation, Some(e), detail, "denied", Some(false))?;
            return Err(ApiError::denied("владелец не подтвердил операцию"));
        }
        if answer == Decision::Session {
            self.lock().agents.granted.insert(grant);
        }
        Ok(Some(true))
    }
}

/// Поля, которые владелец разрешил показывать. Без явного списка не выдаётся ничего:
/// разрешение «все поля» включало бы и те, что появятся в записи позже.
fn field_allowed(e: &EntryView, field: &str) -> bool {
    e.attrs.get("ai_secret_fields").is_some_and(|list| list.split(',').map(str::trim).any(|f| !f.is_empty() && f == field))
}

/// Адрес сервиса без пути и параметров: в них бывают токены.
fn webauth_url(e: &EntryView) -> String {
    crate::browser::url_for(&e.url)
}

/// Что владелец разрешил агенту делать с записью. Пустой список: агент запись не видит.
fn grants(e: &EntryView, ops: &[Operation]) -> Vec<String> {
    let mut can = vec![];
    if ops.contains(&Operation::Auth) && switch_on(e, "ai_auth_until") && !webauth_url(e).is_empty() {
        can.push("http_request".to_owned());
    }
    if ops.contains(&Operation::Auth) && switch_on(e, "ai_totp_until") && e.secrets.iter().any(|s| s == arsenal_core::totp::FIELD)
    {
        can.push("get_totp".to_owned());
    }
    if ops.contains(&Operation::Secret) && switch_on(e, "ai_secret_until") {
        let fields = e.secrets.iter().filter(|f| *f != arsenal_core::model::S_PRIVATE_KEY && field_allowed(e, f));
        can.extend(fields.map(|f| format!("get_secret:{f}")));
    }
    can
}

/// Разрешение в записи действует до указанного срока.
fn switch_on(e: &EntryView, attr: &str) -> bool {
    e.attrs.get(attr).and_then(|v| v.parse::<DateTime<Utc>>().ok()).is_some_and(|t| t > Utc::now())
}

/// Управляющие символы, перевод строки, невидимые и меняющие направление текста.
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{00AD}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}' | '\u{E0000}'..='\u{E007F}')
}

/// Обрезка после маскирования. Если вывод был длиннее предела, хвост отбрасывается с запасом:
/// на его границе мог остаться кусок секрета, который маскирование не узнало.
/// Что владелец видит перед подписью. Длинные данные показаны не полностью, и отпечаток не даёт
/// подменить скрытую часть после разрешения на сессию.
fn sign_detail(namespace: &str, data: &str) -> String {
    use sha2::{Digest, Sha256};
    const SHOWN: usize = 2000;
    let total = data.chars().count();
    if total <= SHOWN {
        return format!("{namespace}: {data}");
    }
    let hash: String = Sha256::digest(data.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    let shown: String = data.chars().take(SHOWN).collect();
    format!("{namespace}: данные показаны не полностью, скрыто символов: {}, SHA-256 {hash}\n{shown}", total - SHOWN)
}

fn cut(text: String, max: usize, truncated: bool) -> String {
    if !truncated && text.len() <= max {
        return text;
    }
    let keep = if truncated { text.rfind('\n').unwrap_or(0).min(max) } else { max };
    let mut end = keep.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n[вывод обрезан]", &text[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_table() {
        use Gate::*;
        let ask = |s| Ask { allow_session: s };
        // level, read_only, listed, dangerous, granted
        assert_eq!(gate("auto", false, true, false, false), Allow);
        assert_eq!(gate("auto", false, false, false, false), ask(true));
        assert_eq!(gate("auto", false, false, false, true), Allow);
        assert_eq!(gate("auto", false, false, true, true), ask(false));
        assert_eq!(gate("session", false, true, false, false), ask(true));
        assert_eq!(gate("session", false, false, false, true), Allow);
        assert_eq!(gate("always", false, true, false, true), ask(false));
        assert_eq!(gate("что-то", false, true, false, true), ask(false));
        assert!(matches!(gate("auto", true, false, false, true), Refuse(_)));
        assert_eq!(gate("auto", true, true, false, false), Allow);
    }

    #[test]
    fn hidden_characters() {
        assert!("a\nb\u{202e}\u{200b}\u{0}\r".chars().filter(|c| hidden(*c)).count() == 5);
        assert!(!"echo 'привет' | grep x".chars().any(hidden));
    }

    #[test]
    fn cutting() {
        assert_eq!(cut("привет".into(), 100, false), "привет");
        assert_eq!(cut("line1\nsecr".into(), 100, true), "line1\n[вывод обрезан]");
        assert!(cut("привет".into(), 3, false).starts_with("п\n"));
    }
}
