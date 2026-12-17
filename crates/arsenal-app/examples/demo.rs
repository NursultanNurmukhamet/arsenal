//! Создаёт демонстрационное хранилище в указанной папке данных: cargo run -p arsenal-app --example demo -- ПАПКА [ЗАПИСЕЙ]
//! Пароль хранилища: demo password 1. Адреса и секреты вымышленные.

use std::{path::Path, sync::Arc, time::Instant};

use arsenal_app::{App, Caller, Host, Result, Terminal};
use serde_json::{Value, json};

struct Quiet;

impl Host for Quiet {
    fn emit(&self, _: Value) {}
    fn copy_secret(&self, _: &str, _: u32) -> Result<()> {
        Ok(())
    }
    fn terminals(&self) -> Vec<Terminal> {
        vec![]
    }
    fn open_terminal(&self, _: &str, _: &Path, _: &[String], _: &[(String, String)]) -> Result<()> {
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut a = std::env::args().skip(1);
    let dir = std::path::absolute(a.next().expect("укажите папку")).expect("путь");
    let count: usize = a.next().and_then(|n| n.parse().ok()).unwrap_or(0);
    let vault = dir.join("demo.kdbx");
    let app = App::start(&dir, Arc::new(Quiet), &arsenal_core::ipc::endpoint("demo").expect("канал"))?;
    let call = async |m: &str, p: Value| app.call(Caller::Ui, m, p).await;
    call("vault.create", json!({ "path": vault, "password": "demo password 1" })).await?;
    let key = call("keys.generate", json!({ "title": "Рабочий ключ", "algorithm": "ed25519", "comment": "demo" })).await?;
    let port = std::env::var("DEMO_SSH_PORT").unwrap_or_else(|_| "22".into());
    let host = std::env::var("DEMO_SSH_HOST").unwrap_or_else(|_| "192.0.2.10".into());
    for (title, env, provider) in [("web-1", "prod", "hetzner"), ("api-stage", "stage", "aws"), ("dev-box", "dev", "home")] {
        let attrs = json!({ "host": host, "port": port, "env": env, "provider": provider, "os": "debian", "key": key["id"], "ai": "session" });
        let patch = json!({ "title": title, "username": "root", "tags": [env], "attrs": attrs, "favorite": title == "web-1" });
        call("entries.create", json!({ "kind": "server", "patch": patch })).await?;
    }
    let patch = json!({ "title": "GitLab", "attrs": { "service": "gitlab" }, "secrets": { "value": "glpat-demo-000" } });
    call("entries.create", json!({ "kind": "token", "patch": patch })).await?;
    call("entries.create", json!({ "kind": "password", "patch": { "title": "Почта", "username": "demo@example.com", "url": "https://mail.example.com", "secrets": { "Password": "qwerty123" } } })).await?;
    if std::env::var_os("DEMO_AGENT").is_some() {
        let a = json!({ "name": "Demo AI", "description": "", "minutes": 60, "scope": { "tags": ["prod"] }, "operations": ["list", "exec"],
            "read_only": false, "per_minute": 60, "max_output": 4096, "timeout_secs": 20 });
        std::fs::write(dir.join("token"), call("agents.create", a).await?["token"].as_str().unwrap_or_default())?;
    }
    if count > 0 {
        // Большая библиотека создаётся одним импортом, чтобы не сохранять файл тысячи раз.
        let csv = dir.join("many.csv");
        let rows: String = (0..count).map(|i| format!("server-{i},https://s{i}.example.com,user{i},Secret-{i}-x9\n")).collect();
        std::fs::write(&csv, format!("name,url,username,password\n{rows}"))?;
        let p = call("import.preview", json!({ "source": "auto", "path": csv })).await?;
        let rows: Vec<Value> = (0..count).map(|i| json!({ "index": i, "action": "add" })).collect();
        let t = Instant::now();
        call("import.apply", json!({ "token": p["token"], "rows": rows })).await?;
        println!("импорт {count}: {:?}", t.elapsed());
        std::fs::remove_file(csv)?;
        for (m, p) in [("entries.list", Value::Null), ("health.report", Value::Null), ("ansible.inventory", json!({}))] {
            let t = Instant::now();
            call(m, p).await?;
            println!("{m}: {:?}", t.elapsed());
        }
        let t = Instant::now();
        call("entries.update", json!({ "id": key["id"], "patch": { "notes": "x" } })).await?;
        println!("сохранение правки: {:?}", t.elapsed());
        call("vault.lock", Value::Null).await?;
        let t = Instant::now();
        call("vault.unlock", json!({ "path": vault, "password": "demo password 1" })).await?;
        println!("разблокировка: {:?}, файл {} КБ", t.elapsed(), std::fs::metadata(&vault)?.len() / 1024);
    }
    println!("готово: {}", vault.display());
    Ok(())
}
