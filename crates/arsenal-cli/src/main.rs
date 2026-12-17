//! Команда `arsenal`: доступ к работающему приложению из скриптов, Ansible и WSL. Контракт в docs/api.md.

use std::{
    io::{IsTerminal, Write},
    path::PathBuf,
    process::exit,
};

mod browser_install;

use arsenal_app::service;
use arsenal_core::ipc;
use clap::{Parser, Subcommand};
use serde_json::{Value, json};

#[derive(Parser)]
#[command(name = "arsenal", version, about = "Arsenal: секреты и SSH-ключи из работающего приложения")]
struct Cli {
    /// Открыть быстрый поиск в окне Arsenal.
    #[arg(long)]
    quick_search: bool,
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Состояние приложения и хранилища.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Список записей.
    List {
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Карточка записи или значение одного поля.
    Get {
        name: String,
        #[arg(long)]
        field: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Подключиться к серверу в текущем терминале.
    Connect { name: String },
    /// Загрузить ключ в ssh-agent Arsenal.
    AgentAdd {
        name: String,
        #[arg(long)]
        minutes: Option<u32>,
    },
    /// Напечатать переменную окружения для ssh.
    AgentEnv,
    /// Открыть Unix-сокет и передавать запросы агенту Arsenal.
    AgentBridge {
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Связать stdin и stdout с агентом (используется мостом WSL).
    AgentRelay,
    /// Динамический инвентарь Ansible.
    Inventory {
        #[arg(long)]
        list: bool,
        #[arg(long, conflicts_with = "list")]
        host: Option<String>,
        #[arg(long)]
        group: Option<String>,
    },
    /// Пароль ansible-vault.
    VaultPassword { name: String },
    /// Экспортировать всю библиотеку. Пароли спрашиваются в терминале.
    Export {
        #[arg(long)]
        format: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Заблокировать хранилище.
    Lock,
    /// Отозвать все токены агентов ИИ и выгрузить ключи.
    EmergencyStop,
    /// Связь с расширением браузера.
    Browser {
        #[command(subcommand)]
        action: BrowserCmd,
    },
}

#[derive(Subcommand)]
enum BrowserCmd {
    /// Разрешить расширению Arsenal обращаться к приложению (Chrome, Edge, Brave, Chromium, Firefox).
    Install {
        /// ID распакованного расширения, если оно загружено без ключа из manifest.json.
        #[arg(long = "extension-id")]
        extension_id: Vec<String>,
    },
    /// Убрать эту связь.
    Uninstall,
}

fn fail(code: i32, message: &str) -> ! {
    eprintln!("arsenal: {message}");
    exit(code)
}

async fn call(method: &str, params: Value) -> Value {
    let endpoint = match std::env::var("ARSENAL_SERVICE").ok().filter(|s| !s.is_empty()) {
        Some(e) => e,
        None => service::default_endpoint().unwrap_or_else(|e| fail(1, &e.to_string())),
    };
    match service::request(&endpoint, method, params).await {
        Err(_) => fail(3, "приложение Arsenal не запущено"),
        Ok(Ok(v)) => v,
        Ok(Err((code, message))) => fail(
            match code.as_str() {
                "locked" | "no_vault" => 4,
                "not_found" => 5,
                "denied" | "wrong_key" | "throttled" => 6,
                "invalid" => 2,
                _ => 1,
            },
            &message,
        ),
    }
}

fn print_json(v: &Value) {
    say(&format!("{}\n", serde_json::to_string_pretty(v).unwrap_or_default()));
}

/// Закрытый читателем канал (`arsenal list | head`) не ошибка.
fn say(text: &str) {
    let mut o = std::io::stdout().lock();
    if o.write_all(text.as_bytes()).and_then(|_| o.flush()).is_err() {
        exit(0);
    }
}

/// Секрет печатается без перевода строки, чтобы скрипт получил точное значение.
fn print_secret(v: &Value) {
    let text = v["value"].as_str().unwrap_or_default();
    say(text);
    if std::io::stdout().is_terminal() {
        say("\n");
    }
}

async fn agent_endpoint() -> String {
    call("status", Value::Null).await["agent_endpoint"].as_str().unwrap_or_default().to_owned()
}

fn main() {
    if arsenal_app::askpass::run_if_requested() {
        return;
    }
    let cli = Cli::parse();
    let rt = tokio::runtime::Runtime::new().unwrap_or_else(|e| fail(1, &e.to_string()));
    rt.block_on(run(cli));
    // Чтение stdin в tokio идёт в отдельном потоке и задержало бы обычный выход.
    exit(0);
}

async fn run(cli: Cli) {
    if cli.quick_search {
        call("quick_search", Value::Null).await;
        return;
    }
    let Some(command) = cli.command else { fail(2, "не указана команда, см. arsenal --help") };
    match command {
        Cmd::Browser { action } => {
            let result = match action {
                BrowserCmd::Install { extension_id } => browser_install::install(&extension_id),
                BrowserCmd::Uninstall => browser_install::uninstall(),
            };
            match result {
                Ok(done) if done.is_empty() => say("Браузеры не найдены: нечего менять.\n"),
                Ok(done) => say(&format!("Готово:\n  {}\n", done.join("\n  "))),
                Err(e) => fail(1, &e.to_string()),
            }
        }
        Cmd::Status { json } => {
            let s = call("status", Value::Null).await;
            if json {
                return print_json(&s);
            }
            let state = match s["state"].as_str() {
                Some("unlocked") => "открыто",
                Some("locked") => "заблокировано",
                _ => "нет хранилища",
            };
            let count = |v: &Value| v.as_array().map_or(0, Vec::len);
            say(&format!(
                "Хранилище: {state}\nКлючей в агенте: {}\nАгентов ИИ: {}\n",
                count(&s["loaded_keys"]),
                s["active_agents"]
            ));
        }
        Cmd::List { kind, json } => {
            let mut v = call("entries.list", Value::Null).await;
            if let Some(list) = v.as_array_mut() {
                list.retain(|e| e["trashed"] != true && kind.as_ref().is_none_or(|k| e["kind"] == k.as_str()));
            }
            if json {
                return print_json(&v);
            }
            for e in v.as_array().into_iter().flatten() {
                let s = |k: &str| printable(e[k].as_str().unwrap_or(""));
                say(&format!("{}\t{}\t{}\n", s("kind"), s("title"), printable(e["attrs"]["host"].as_str().unwrap_or(""))));
            }
        }
        Cmd::Get { name, field: None, json } => {
            let e = call("entries.get", json!({ "name": name })).await;
            if json {
                return print_json(&e);
            }
            for k in ["title", "kind", "username", "url", "notes"] {
                if let Some(v) = e[k].as_str().filter(|v| !v.is_empty()) {
                    say(&format!("{k}: {}\n", printable(v)));
                }
            }
            for (k, v) in e["attrs"].as_object().into_iter().flatten() {
                say(&format!("{}: {}\n", printable(k), printable(v.as_str().unwrap_or(""))));
            }
            let names: Vec<&str> = e["secrets"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            say(&format!("секреты: {}\n", printable(&names.join(", "))));
        }
        Cmd::Get { name, field: Some(field), json } => {
            let e = call("entries.get", json!({ "name": name })).await;
            let plain = match field.as_str() {
                "title" | "username" | "url" | "notes" => Some(&e[field.as_str()]),
                f => e["attrs"].get(f),
            };
            let v = match plain {
                Some(v) => json!({ "value": v }),
                None => call("entries.secret", json!({ "id": e["id"], "field": field })).await,
            };
            if json { print_json(&v) } else { print_secret(&v) }
        }
        Cmd::VaultPassword { name } => print_secret(&call("entries.secret", json!({ "name": name, "field": "Password" })).await),
        Cmd::Connect { name } => connect(&name).await,
        Cmd::AgentAdd { name, minutes } => {
            call("ssh.load_key", json!({ "name": name, "minutes": minutes })).await;
        }
        Cmd::AgentEnv => {
            let ep = agent_endpoint().await;
            if cfg!(windows) {
                say(&format!("$env:SSH_AUTH_SOCK = '{}'\n", ep.replace('\'', "''")));
            } else {
                say(&format!("SSH_AUTH_SOCK='{}'; export SSH_AUTH_SOCK;\n", ep.replace('\'', "'\\''")));
            }
        }
        Cmd::AgentBridge { socket } => bridge(socket).await,
        Cmd::AgentRelay => relay().await,
        Cmd::Inventory { host, group, .. } => {
            let v = call("ansible.inventory", json!({ "group": group })).await;
            match host {
                Some(h) => match v["_meta"]["hostvars"].get(&h) {
                    Some(vars) => print_json(vars),
                    None => fail(5, "нет такого сервера"),
                },
                None => print_json(&v),
            }
        }
        Cmd::Export { format, out } => export(&format, out).await,
        Cmd::Lock => {
            call("vault.lock", Value::Null).await;
        }
        Cmd::EmergencyStop => {
            call("agents.emergency_stop", Value::Null).await;
        }
    }
}

/// Имена приходят в том числе из импорта: управляющие символы не должны попасть в терминал.
fn printable(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

async fn connect(name: &str) {
    let c = call("ssh.command", json!({ "name": name })).await;
    if c["has_key"] == true {
        call("ssh.load_key", json!({ "name": name, "minutes": null })).await;
    }
    let args = c["args"].as_array().into_iter().flatten().filter_map(Value::as_str);
    let status = std::process::Command::new(arsenal_app::ssh::program("ssh"))
        .args(args)
        .env("SSH_AUTH_SOCK", c["agent"].as_str().unwrap_or_default())
        .status();
    match status {
        Ok(s) => exit(s.code().unwrap_or(1)),
        Err(e) => fail(1, &format!("ssh не запустился: {e}")),
    }
}

async fn relay() {
    let s = call("status", Value::Null).await;
    if s["state"] != "unlocked" {
        fail(4, "хранилище заблокировано");
    }
    let agent = ipc::connect(s["agent_endpoint"].as_str().unwrap_or_default()).await;
    let agent = agent.unwrap_or_else(|e| fail(3, &format!("ssh-agent недоступен: {e}")));
    let (mut from_agent, mut to_agent) = tokio::io::split(agent);
    let (mut input, mut output) = (tokio::io::stdin(), tokio::io::stdout());
    tokio::select! {
        _ = tokio::io::copy(&mut input, &mut to_agent) => {}
        _ = copy_flush(&mut from_agent, &mut output) => {}
    }
}

/// stdout буферизуется, а ответ агента нужен сразу.
async fn copy_flush(
    from: &mut (impl tokio::io::AsyncRead + Unpin),
    to: &mut (impl tokio::io::AsyncWrite + Unpin),
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        to.write_all(&buf[..n]).await?;
        to.flush().await?;
    }
}

#[cfg(unix)]
async fn bridge(socket: Option<PathBuf>) {
    let path = match socket {
        Some(p) => p.to_string_lossy().into_owned(),
        None => ipc::endpoint("bridge").unwrap_or_else(|e| fail(1, &e.to_string())),
    };
    let endpoint = agent_endpoint().await;
    let mut listener = ipc::Listener::bind(&path).unwrap_or_else(|e| fail(1, &format!("{path}: {e}")));
    say(&format!("SSH_AUTH_SOCK='{}'; export SSH_AUTH_SOCK;\n", path.replace('\'', "'\\''")));
    let mut stop =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap_or_else(|e| fail(1, &e.to_string()));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => return,
            _ = stop.recv() => return,
            c = listener.accept() => {
                let Ok(mut client) = c else { continue };
                let endpoint = endpoint.clone();
                tokio::spawn(async move {
                    if let Ok(mut agent) = ipc::connect(&endpoint).await {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut agent).await;
                    }
                });
            }
        }
    }
}

#[cfg(not(unix))]
async fn bridge(_: Option<PathBuf>) {
    fail(1, "мост нужен только в Linux и WSL: запустите там скрипт arsenal-agent-bridge");
}

async fn export(format: &str, out: PathBuf) {
    let ask = |prompt: &str| {
        rpassword::prompt_password(prompt).unwrap_or_else(|e| fail(1, &format!("нужен терминал для ввода пароля: {e}")))
    };
    let full = std::path::absolute(&out).unwrap_or_else(|e| fail(2, &e.to_string()));
    let mut p = json!({ "format": format, "path": full, "scope": { "all": true } });
    match format {
        "kdbx" | "arsenal_json" => {
            let first = ask("Пароль для файла: ");
            if first != ask("Ещё раз: ") {
                fail(2, "пароли не совпадают");
            }
            p["password"] = json!(first);
            p["master_password"] = json!(ask("Мастер-пароль хранилища: "));
        }
        "csv" | "bitwarden_json" | "dotenv" | "ppk" => {
            eprintln!("Внимание: файл будет содержать секреты в открытом виде.");
            p["master_password"] = json!(ask("Мастер-пароль хранилища: "));
        }
        _ => {}
    }
    let r = call("export.run", p).await;
    eprintln!("Записей: {}", r["count"]);
}
