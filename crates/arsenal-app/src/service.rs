//! Канал для CLI и Ansible: named pipe или Unix-сокет, доступный только текущему пользователю.

use std::{io, sync::Arc, time::Duration};

use arsenal_core::ipc::{self, Listener, read_frame, write_frame};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{App, Caller};

const MAX_FRAME: usize = 16 * 1024 * 1024;

pub fn default_endpoint() -> io::Result<String> {
    ipc::endpoint("service")
}

/// Отдельный канал для расширения браузера: у него свой короткий список методов.
pub fn browser_endpoint() -> io::Result<String> {
    ipc::endpoint("browser")
}

/// Канал CLI и Ansible.
pub fn serve(app: &Arc<App>, endpoint: &str) -> io::Result<tokio::task::JoinHandle<()>> {
    serve_as(app, endpoint, Caller::Cli)
}

/// Занимает канал и обслуживает его, пока живёт приложение. Все запросы идут от имени `caller`.
pub fn serve_as(app: &Arc<App>, endpoint: &str, caller: Caller) -> io::Result<tokio::task::JoinHandle<()>> {
    let mut listener = Listener::bind(endpoint)?;
    let weak = Arc::downgrade(app);
    Ok(tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok(mut s) => {
                    let weak = weak.clone();
                    tokio::spawn(async move {
                        while let Ok(Some(req)) = read_frame(&mut s, MAX_FRAME).await {
                            let Some(app) = weak.upgrade() else { break };
                            let answer = answer(&app, caller, &req).await.to_string();
                            if write_frame(&mut s, answer.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                    });
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }))
}

async fn answer(app: &Arc<App>, caller: Caller, req: &[u8]) -> Value {
    #[derive(Deserialize)]
    struct Request {
        method: String,
        #[serde(default)]
        params: Value,
    }
    let result = match serde_json::from_slice::<Request>(req) {
        Ok(r) => app.call(caller, &r.method, r.params).await,
        Err(e) => Err(e.into()),
    };
    match result {
        Ok(v) => json!({ "ok": v }),
        Err(e) => json!({ "error": e }),
    }
}

/// Один запрос к работающему приложению. Внешняя ошибка: приложение не запущено.
pub async fn request(endpoint: &str, method: &str, params: Value) -> io::Result<Result<Value, (String, String)>> {
    let mut s = ipc::connect(endpoint).await?;
    write_frame(&mut s, json!({ "method": method, "params": params }).to_string().as_bytes()).await?;
    let frame = read_frame(&mut s, MAX_FRAME).await?.ok_or(io::ErrorKind::UnexpectedEof)?;
    let mut v: Value = serde_json::from_slice(&frame)?;
    Ok(match v.get("error") {
        Some(e) => {
            let text = |k: &str| e[k].as_str().unwrap_or_default().to_owned();
            Err((text("code"), text("message")))
        }
        None => Ok(v["ok"].take()),
    })
}
