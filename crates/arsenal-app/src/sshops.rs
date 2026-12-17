//! Методы ssh.* и rotate.*: ключ в агент, подключение, ssh config, установка и ротация ключей.

use std::{path::PathBuf, time::Duration};

use arsenal_core::{
    agent::Agent as SshAgent,
    ipc,
    model::{EntryPatch, EntryView, Kind},
    sshkey::{self, KeyAlgorithm},
    vault::write_file_atomic,
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    app::{App, Caller, Id, Ref, args, entry_event, event, resolve, unknown},
    askpass,
    entries::key_patch,
    error::{ApiError, Result},
    ssh::{self, ExecOptions, Output, Target},
};

const STEP: ExecOptions = ExecOptions { max_output: 16 * 1024, timeout: Duration::from_secs(40) };

fn read_text(path: &std::path::Path) -> Result<String> {
    match std::fs::read(path) {
        Ok(b) => String::from_utf8(b).map_err(|_| ApiError::invalid("файл не в кодировке UTF-8")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e.into()),
    }
}

fn line_for(public: &str) -> Vec<u8> {
    format!("{}\n", public.trim()).into_bytes()
}

impl App {
    fn target(&self, id: Uuid) -> Result<(EntryView, Target)> {
        let mut g = self.lock();
        let v = &g.open()?.vault;
        Ok((v.entry(id)?, ssh::target(v, id)?))
    }

    fn load_into_agent(&self, caller: Caller, id: Uuid, minutes: Option<u32>) -> Result<()> {
        let mut g = self.lock();
        let minutes = minutes.unwrap_or(g.store.local.settings.key_minutes);
        let o = g.open()?;
        let e = o.vault.entry(id)?;
        let ids = match e.kind {
            Kind::SshKey => vec![id],
            Kind::Server => ssh::target(&o.vault, id)?.keys,
            _ => return Err(ApiError::invalid("эта запись не ключ и не сервер")),
        };
        if ids.is_empty() {
            return Err(ApiError::invalid("к серверу не привязан SSH-ключ"));
        }
        for (key_id, key, title) in ssh::load_keys(&o.vault, &ids)? {
            self.ssh_agent.ring.add(key_id, key, &title, Duration::from_secs(u64::from(minutes) * 60))?;
        }
        self.log(&mut g, entry_event(caller, "load_key", &e, format!("на {minutes} мин")))?;
        drop(g);
        self.emit("status");
        Ok(())
    }

    /// Команда для терминала. Канал агента указан явно: терминал может не унаследовать окружение.
    fn terminal_args(&self, t: &Target) -> Vec<String> {
        let mut a = vec![];
        if !t.keys.is_empty() {
            a.extend(["-o".to_owned(), format!("IdentityAgent={}", self.ssh_agent.endpoint())]);
        }
        a.extend(t.args());
        a
    }

    pub(crate) async fn call_ssh(&self, caller: Caller, method: &str, params: Value) -> Result<Value> {
        match method {
            "ssh.load_key" => {
                #[derive(Deserialize)]
                struct P {
                    #[serde(flatten)]
                    entry: Ref,
                    minutes: Option<u32>,
                }
                let p: P = args(params)?;
                let id = resolve(&self.lock().open()?.vault, &p.entry)?.id;
                self.load_into_agent(caller, id, p.minutes)?;
                Ok(self.status(&mut self.lock()))
            }
            "ssh.unload_key" => {
                let p: Id = args(params)?;
                self.ssh_agent.ring.remove(p.id);
                self.emit("status");
                Ok(self.status(&mut self.lock()))
            }
            "ssh.command" => {
                let id = resolve(&self.lock().open()?.vault, &args(params)?)?.id;
                let (_, t) = self.target(id)?;
                let (program, list) = (ssh::program("ssh"), self.terminal_args(&t));
                let quote = |s: &String| if s.contains(' ') { format!("\"{s}\"") } else { s.clone() };
                let command = format!("ssh {}", list.iter().map(quote).collect::<Vec<_>>().join(" "));
                Ok(json!({ "command": command, "program": program, "args": list, "agent": self.ssh_agent.endpoint(),
                    "has_key": !t.keys.is_empty() }))
            }
            "ssh.connect" => {
                let p: Id = args(params)?;
                let (e, t) = self.target(p.id)?;
                if !t.keys.is_empty() {
                    self.load_into_agent(caller, p.id, None)?;
                }
                let env = [("SSH_AUTH_SOCK".to_owned(), self.ssh_agent.endpoint().to_owned())];
                self.host.open_terminal(&self.settings().terminal, &ssh::program("ssh"), &self.terminal_args(&t), &env)?;
                let mut g = self.lock();
                g.open()?.touch(p.id);
                self.log(&mut g, entry_event(caller, "connect", &e, &t.host))?;
                self.emit("entries");
                Ok(Value::Null)
            }
            "ssh.check" => {
                #[derive(Deserialize)]
                struct P {
                    ids: Vec<Uuid>,
                }
                let p: P = args(params)?;
                let targets: Vec<Target> = p.ids.iter().filter_map(|id| self.target(*id).ok()).map(|t| t.1).collect();
                let mut out = vec![];
                // За один раз не больше 32 подключений, чтобы проверка не походила на сканирование сети.
                for part in targets.chunks(32) {
                    let mut set = tokio::task::JoinSet::new();
                    for t in part.iter().cloned() {
                        // Сервер за промежуточным хостом напрямую не проверить.
                        set.spawn(async move {
                            let ms = if t.jumps.is_empty() { ssh::online(&t.host, t.port).await } else { None };
                            json!({ "id": t.id, "online": if t.jumps.is_empty() { json!(ms.is_some()) } else { Value::Null }, "ms": ms })
                        });
                    }
                    out.extend(set.join_all().await);
                }
                Ok(json!(out))
            }
            "ssh.config_preview" => {
                let path = self.host.home()?.join(".ssh").join("config");
                let current = read_text(&path)?;
                let targets: Vec<Target> = {
                    let mut g = self.lock();
                    let v = &g.open()?.vault;
                    let servers = v.entries().into_iter().filter(|e| e.kind == Kind::Server && !e.trashed);
                    servers.filter_map(|e| ssh::target(v, e.id).ok()).collect()
                };
                let text = ssh::merge_config(&current, &ssh::config_block(&targets, self.ssh_agent.endpoint()))?;
                let diff = similar::TextDiff::from_lines(&current, &text).unified_diff().context_radius(3).to_string();
                Ok(json!({ "path": path, "diff": diff, "text": text }))
            }
            "ssh.config_apply" => {
                #[derive(Deserialize)]
                struct P {
                    text: String,
                }
                let p: P = args(params)?;
                let dir = self.host.home()?.join(".ssh");
                let path = dir.join("config");
                make_private_dir(&dir)?;
                let mut backup: Option<PathBuf> = None;
                if path.exists() {
                    let b = dir.join(format!("config.arsenal-{}.bak", chrono::Utc::now().format("%Y%m%dT%H%M%S%3f")));
                    write_file_atomic(&b, &std::fs::read(&path)?)?;
                    backup = Some(b);
                }
                write_file_atomic(&path, p.text.as_bytes())?;
                self.log(&mut self.lock(), event(caller, "ssh_config", ""))?;
                Ok(json!({ "backup": backup }))
            }
            "ssh.trust_host" => self.trust_host(caller, params).await,
            "ssh.copy_id" => {
                #[derive(Deserialize)]
                struct P {
                    id: Uuid,
                    key: Uuid,
                    password: Option<Zeroizing<String>>,
                }
                let p: P = args(params)?;
                let (e, t) = self.target(p.id)?;
                let (public, saved, keys) = {
                    let mut g = self.lock();
                    let v = &g.open()?.vault;
                    let key = v.entry(p.key)?;
                    let public = key.attrs.get("public_key").cloned();
                    let public = public.ok_or_else(|| ApiError::invalid("у ключа нет публичной части"))?;
                    (public, v.secret(p.id, "Password").ok(), ssh::load_keys(v, &t.keys)?)
                };
                let password = p.password.filter(|p| !p.is_empty()).or(saved);
                let out = match password {
                    Some(pw) => self.exec_with_password(&t, keys, pw, ssh::INSTALL_KEY, &line_for(&public)).await?,
                    None => ssh::exec(&t, keys, ssh::INSTALL_KEY, Some(&line_for(&public)), &STEP).await?,
                };
                check(&out)?;
                self.log(&mut self.lock(), entry_event(caller, "copy_id", &e, ""))?;
                Ok(json!({ "output": out.text }))
            }
            "rotate.start" => {
                #[derive(Deserialize)]
                struct P {
                    server: Uuid,
                    algorithm: KeyAlgorithm,
                }
                let p: P = args(params)?;
                self.rotate_start(caller, p.server, p.algorithm).await
            }
            "rotate.finish" => {
                #[derive(Deserialize)]
                struct P {
                    server: Uuid,
                    new_key: Uuid,
                }
                let p: P = args(params)?;
                self.rotate_finish(caller, p.server, p.new_key).await
            }
            _ => Err(unknown(method)),
        }
    }

    async fn rotate_start(&self, caller: Caller, server: Uuid, alg: KeyAlgorithm) -> Result<Value> {
        let (e, t) = self.target(server)?;
        let old = e.attrs.get("key").and_then(|k| k.parse::<Uuid>().ok());
        let old = old.ok_or_else(|| ApiError::invalid("к серверу не привязан ключ, используйте установку ключа"))?;
        let previous = e.attrs.get("previous_key").and_then(|k| k.parse::<Uuid>().ok());
        if previous.is_some_and(|id| self.lock().open().is_ok_and(|o| o.vault.entry(id).is_ok())) {
            // Иначе ссылка на первый ключ потерялась бы, а на сервере он остался бы разрешён.
            return Err(ApiError::invalid("сначала завершите предыдущую замену: удалите старый ключ с сервера"));
        }
        let title = format!("{} {}", e.title, chrono::Utc::now().format("%Y-%m-%d"));
        let key = tokio::task::block_in_place(|| sshkey::generate(alg, &title))?;
        let public = sshkey::info(&key)?.public_key;
        let (old_keys, new_id) = {
            let mut g = self.lock();
            let o = g.open()?;
            let pass = o.vault.secret(old, "Password").ok();
            let patch = key_patch(&title, &key, pass)?;
            let keys = ssh::load_keys(&o.vault, &t.keys)?;
            // Ключ сначала сохраняется в базе: потеря ключа после раскатки закрыла бы доступ.
            let id = tokio::task::block_in_place(|| o.mutate(|v| Ok(v.add_entry(Kind::SshKey, Some(e.group), &patch)?)))?;
            (keys, id)
        };
        self.emit("entries");
        let out = ssh::exec(&t, old_keys, ssh::INSTALL_KEY, Some(&line_for(&public)), &STEP).await?;
        check(&out)?;

        // Вход проверяется только новым ключом; ключи промежуточных серверов остаются прежними.
        let ids: Vec<Uuid> = [new_id].into_iter().chain(t.keys.iter().copied()).collect();
        let keys = ssh::load_keys(&self.lock().open()?.vault, &ids)?;
        let test = ssh::exec_as(&t, keys, Some(&public), "echo arsenal-ok", None, &STEP).await?;
        let verified = test.status == Some(0) && test.text.lines().any(|l| l.trim() == "arsenal-ok");
        let mut g = self.lock();
        if verified {
            let patch = EntryPatch {
                attrs: [("key".into(), new_id.to_string()), ("previous_key".into(), old.to_string())].into(),
                ..Default::default()
            };
            tokio::task::block_in_place(|| g.open()?.mutate(|v| Ok(v.update_entry(server, &patch)?)))?;
        }
        let mut ev = entry_event(caller, "rotate_start", &e, &title);
        ev.outcome = if verified { "ok" } else { "error" }.into();
        self.log(&mut g, ev)?;
        self.emit("entries");
        Ok(json!({ "new_key": new_id, "verified": verified, "output": test.text }))
    }

    async fn rotate_finish(&self, caller: Caller, server: Uuid, new_key: Uuid) -> Result<Value> {
        let (e, t) = self.target(server)?;
        let link = |name: &str| e.attrs.get(name).and_then(|k| k.parse::<Uuid>().ok());
        let old = link("previous_key").filter(|o| *o != new_key);
        let (Some(old), true) = (old, link("key") == Some(new_key)) else {
            return Err(ApiError::invalid("новый ключ ещё не проверен на этом сервере"));
        };
        let (body, new_public, keys) = {
            let mut g = self.lock();
            let v = &g.open()?.vault;
            let new_public = v.entry(new_key)?.attrs.get("public_key").cloned();
            let new_public = new_public.ok_or_else(|| ApiError::invalid("у нового ключа нет публичной части"))?;
            let public = v.entry(old)?.attrs.get("public_key").cloned().unwrap_or_default();
            let body = public.split(' ').nth(1).unwrap_or("").to_owned();
            if body.len() < 40 {
                return Err(ApiError::invalid("у старого ключа нет публичной части"));
            }
            (body, new_public, ssh::load_keys(v, &t.keys)?)
        };
        // Команда идёт с новым ключом, поэтому старый удаляется, только если новый действительно пускает.
        let out = ssh::exec_as(&t, keys, Some(&new_public), ssh::REMOVE_KEY, Some(&line_for(&body)), &STEP).await?;
        check(&out)?;
        let mut g = self.lock();
        let used = g.open()?.vault.entries().iter().any(|x| !x.trashed && x.attrs.get("key") == Some(&old.to_string()));
        let patch = EntryPatch { attrs: [("previous_key".into(), String::new())].into(), ..Default::default() };
        tokio::task::block_in_place(|| {
            g.open()?.mutate(|v| {
                v.update_entry(server, &patch)?;
                // Ключ, которым пользуются другие серверы, остаётся.
                if !used {
                    v.trash_entry(old)?;
                }
                Ok(())
            })
        })?;
        self.ssh_agent.ring.remove(old);
        self.log(&mut g, entry_event(caller, "rotate_finish", &e, ""))?;
        self.emit("entries");
        Ok(json!({ "output": out.text, "old_key_kept": used }))
    }

    async fn exec_with_password(
        &self,
        t: &Target,
        keys: Vec<(Uuid, ssh_key::PrivateKey, String)>,
        password: Zeroizing<String>,
        command: &str,
        stdin: &[u8],
    ) -> Result<Output> {
        let helper = self.host.askpass().ok_or_else(|| ApiError::new("unsupported", "вход по паролю недоступен"))?;
        let name = format!("x{}", &Uuid::new_v4().simple().to_string()[..16]);
        let agent = SshAgent::start(&ipc::endpoint(&name)?)?;
        for (id, key, title) in keys {
            agent.ring.add(id, key, &title, Duration::from_secs(60))?;
        }
        let responder = askpass::Responder::start(password)?;
        let env = [
            ("SSH_ASKPASS", helper.into_os_string()),
            ("SSH_ASKPASS_REQUIRE", "force".into()),
            ("DISPLAY", std::env::var_os("DISPLAY").unwrap_or_else(|| ":0".into())),
            (askpass::VAR, responder.endpoint.clone().into()),
            (askpass::KEY, responder.key.clone().into()),
        ];
        ssh::exec_with_password(t, agent.endpoint(), &env, command, stdin, &STEP).await
    }

    /// Показывает отпечатки сервера и, после подтверждения, записывает их в known_hosts.
    async fn trust_host(&self, caller: Caller, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            id: Uuid,
            #[serde(default)]
            confirm: bool,
            /// Отпечатки, которые видел пользователь: записываются только они. Обязательны вместе с `confirm`.
            fingerprints: Option<Vec<String>>,
        }
        let p: P = args(params)?;
        let (e, t) = self.target(p.id)?;
        if !t.jumps.is_empty() {
            return Err(ApiError::new("unsupported", "сервер за промежуточным хостом: подключитесь к нему один раз вручную"));
        }
        let dir = self.host.home()?.join(".ssh");
        let file = dir.join("known_hosts");
        let name = if t.port == 22 { t.host.clone() } else { format!("[{}]:{}", t.host, t.port) };

        let mut find = tokio::process::Command::new(ssh::program("ssh-keygen"));
        find.arg("-F").arg(&name).arg("-f").arg(&file);
        let known = file.exists() && ssh::run(find, None, &STEP).await?.status == Some(0);

        let mut scan = tokio::process::Command::new(ssh::program("ssh-keyscan"));
        scan.args(["-T", "8", "-p", &t.port.to_string(), "--", &t.host]);
        let out = ssh::run(scan, None, &STEP).await?;
        let mut found = vec![];
        for line in out.text.lines().filter(|l| !l.starts_with('#')) {
            let Some((host, key)) = line.trim().split_once(' ') else { continue };
            if host != name {
                continue;
            }
            if let Ok(k) = ssh_key::PublicKey::from_openssh(key) {
                found.push((format!("{} {}", k.algorithm(), k.fingerprint(ssh_key::HashAlg::Sha256)), format!("{name} {key}")));
            }
        }
        found.sort();
        if found.is_empty() {
            return Err(ApiError::new("io", "сервер не ответил или не прислал ключи"));
        }
        let prints: Vec<String> = found.iter().map(|f| f.0.clone()).collect();
        if p.confirm {
            if known {
                return Err(ApiError::invalid("для этого сервера в known_hosts уже есть другая запись, проверьте её вручную"));
            }
            if p.fingerprints.as_ref() != Some(&prints) {
                return Err(ApiError::denied("отпечатки сервера изменились с момента показа"));
            }
            make_private_dir(&dir)?;
            let mut text = read_text(&file)?;
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            for (_, line) in &found {
                text += line;
                text.push('\n');
            }
            write_file_atomic(&file, text.as_bytes())?;
            self.log(&mut self.lock(), entry_event(caller, "trust_host", &e, prints.join(", ")))?;
        }
        Ok(json!({ "fingerprints": prints, "known": known || p.confirm }))
    }
}

fn make_private_dir(dir: &std::path::Path) -> Result<()> {
    if !dir.exists() {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

/// Переводит неудачу ssh в понятную ошибку.
fn check(o: &Output) -> Result<()> {
    if o.status == Some(0) {
        return Ok(());
    }
    if o.text.contains("Host key verification failed") {
        return Err(ApiError::new("unknown_host", "ключ сервера не подтверждён или изменился"));
    }
    let text: String = o.text.trim().chars().take(400).collect();
    Err(ApiError::new(
        "io",
        match (o.timed_out, text.is_empty()) {
            (true, _) => "сервер не ответил вовремя".to_owned(),
            (_, true) => "команда на сервере завершилась с ошибкой".to_owned(),
            _ => format!("сервер ответил ошибкой: {text}"),
        },
    ))
}
