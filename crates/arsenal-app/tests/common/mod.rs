//! Общая часть тестов: приложение во временной папке с поддельной системной частью.
#![allow(dead_code)]

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use arsenal_app::{
    App, Caller,
    error::ApiError,
    host::{Host, Terminal},
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

pub const MASTER: &str = "correct horse battery staple";

type Opened = (PathBuf, Vec<String>);

#[derive(Default)]
pub struct TestHost {
    pub clipboard: Mutex<Option<(String, u32)>>,
    pub opened: Mutex<Option<Opened>>,
    pub quick: Mutex<Option<Vec<u8>>>,
    pub askpass: Option<PathBuf>,
    pub home: PathBuf,
}

impl Host for TestHost {
    fn emit(&self, _: Value) {}
    fn copy_secret(&self, text: &str, seconds: u32) -> Result<(), ApiError> {
        *self.clipboard.lock().unwrap() = Some((text.into(), seconds));
        Ok(())
    }
    fn terminals(&self) -> Vec<Terminal> {
        vec![]
    }
    fn open_terminal(&self, _: &str, program: &Path, args: &[String], _: &[(String, String)]) -> Result<(), ApiError> {
        *self.opened.lock().unwrap() = Some((program.into(), args.to_vec()));
        Ok(())
    }
    fn quick_unlock_problem(&self) -> Option<String> {
        None
    }
    fn quick_store(&self, _: &Path, secret: &[u8]) -> Result<(), ApiError> {
        *self.quick.lock().unwrap() = Some(secret.to_vec());
        Ok(())
    }
    fn quick_load(&self, _: &Path) -> Result<Zeroizing<Vec<u8>>, ApiError> {
        self.quick.lock().unwrap().clone().map(Zeroizing::new).ok_or_else(|| ApiError::invalid("нет"))
    }
    fn quick_exists(&self, _: &Path) -> bool {
        self.quick.lock().unwrap().is_some()
    }
    fn quick_delete(&self, _: &Path) {
        *self.quick.lock().unwrap() = None;
    }
    fn askpass(&self) -> Option<PathBuf> {
        self.askpass.clone()
    }
    fn home(&self) -> Result<PathBuf, ApiError> {
        Ok(self.home.clone())
    }
}

pub struct Fixture {
    pub dir: tempfile::TempDir,
    pub host: Arc<TestHost>,
    pub app: Arc<App>,
    pub port: u16,
}

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

impl Fixture {
    pub async fn new() -> Self {
        Self::with(None, None).await
    }

    pub async fn with(home: Option<PathBuf>, askpass: Option<PathBuf>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let home = home.unwrap_or_else(|| dir.path().join("home"));
        std::fs::create_dir_all(&home).unwrap();
        let host = Arc::new(TestHost { home, askpass, ..Default::default() });
        let port = free_port();
        std::fs::create_dir_all(dir.path().join("data")).unwrap();
        let name = format!("t{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let endpoint = arsenal_core::ipc::endpoint(&name).unwrap();
        let app = App::start(&dir.path().join("data"), host.clone(), &endpoint).unwrap();
        let f = Fixture { dir, host, app, port };
        // Подтверждения канала командной строки и ssh-agent проверяются отдельным тестом.
        let quiet = json!({ "mcp_port": port, "mcp_enabled": true, "cli_access": "allow", "confirm_key_use": false });
        f.ok("settings.set", quiet).await;
        f.ok("vault.create", json!({ "path": f.vault(), "password": MASTER })).await;
        f
    }

    pub fn vault(&self) -> PathBuf {
        self.dir.path().join("work.kdbx")
    }

    pub async fn call(&self, method: &str, params: Value) -> Result<Value, ApiError> {
        self.app.call(Caller::Ui, method, params).await
    }

    pub async fn ok(&self, method: &str, params: Value) -> Value {
        match self.call(method, params).await {
            Ok(v) => v,
            Err(e) => panic!("{method}: {} {}", e.code, e.message),
        }
    }

    pub async fn err(&self, method: &str, params: Value) -> &'static str {
        match self.call(method, params).await {
            Ok(v) => panic!("{method} неожиданно выполнился: {v}"),
            Err(e) => e.code,
        }
    }

    pub async fn add(&self, kind: &str, title: &str, attrs: Value, secrets: Value) -> String {
        let patch = json!({ "title": title, "attrs": attrs, "secrets": secrets });
        self.ok("entries.create", json!({ "kind": kind, "patch": patch })).await["id"].as_str().unwrap().into()
    }

    pub async fn agent(&self, scope: Value, operations: &[&str], read_only: bool) -> Mcp {
        let r = self
            .ok(
                "agents.create",
                json!({
                    "name": "Бот", "description": "", "minutes": 60, "scope": scope, "operations": operations,
                    "read_only": read_only, "per_minute": 600, "max_output": 4096, "timeout_secs": 20,
                }),
            )
            .await;
        Mcp {
            url: format!("http://127.0.0.1:{}/mcp", self.port),
            token: r["token"].as_str().unwrap().into(),
            id: r["agent"]["id"].clone(),
        }
    }

    /// Ждёт запрос подтверждения и отвечает на него.
    pub async fn decide(&self, decision: &str) -> Value {
        for _ in 0..200 {
            if let Some(a) = self.ok("agents.approvals", Value::Null).await.get(0).cloned() {
                self.ok("agents.decide", json!({ "id": a["id"], "decision": decision })).await;
                return a;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("запрос подтверждения не появился");
    }
}

#[derive(Clone)]
pub struct Mcp {
    pub url: String,
    pub token: String,
    pub id: Value,
}

impl Mcp {
    pub async fn rpc(&self, method: &str, params: Value) -> (u16, Value) {
        let r = reqwest::Client::new()
            .post(&self.url)
            .header("authorization", format!("Bearer {}", self.token))
            .header("content-type", "application/json")
            .body(json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string())
            .send()
            .await
            .unwrap();
        (r.status().as_u16(), serde_json::from_str(&r.text().await.unwrap()).unwrap_or(Value::Null))
    }

    /// Возвращает текст и признак ошибки.
    pub async fn tool(&self, name: &str, arguments: Value) -> (String, bool) {
        let (code, v) = self.rpc("tools/call", json!({ "name": name, "arguments": arguments })).await;
        assert_eq!(code, 200, "{v}");
        let r = &v["result"];
        (r["content"][0]["text"].as_str().unwrap().into(), r["isError"].as_bool().unwrap())
    }
}
