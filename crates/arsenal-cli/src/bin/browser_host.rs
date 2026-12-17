//! Посредник native messaging: браузер запускает его для расширения Arsenal.
//!
//! Браузер пишет в stdin сообщения «длина (4 байта, порядок байт системы) + JSON» и читает ответы так
//! же из stdout. Посредник пересылает только методы `browser.*` в канал браузера работающего
//! приложения; список методов ещё раз проверяет само приложение. Паролей посредник не хранит.

use std::io::{self, Read, Write};

use arsenal_app::service;
use serde_json::{Value, json};

/// Запросы расширения маленькие. Больше этого предела значит ошибку или атаку.
const MAX_IN: usize = 64 * 1024;
/// Браузер не принимает ответ больше 1 МБ.
const MAX_OUT: usize = 1024 * 1024;

fn read_message(input: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match input.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_ne_bytes(len) as usize;
    if len > MAX_IN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "сообщение слишком большое"));
    }
    let mut buf = vec![0u8; len];
    input.read_exact(&mut buf)?;
    Ok(Some(buf))
}

fn write_message(output: &mut impl Write, value: &Value) -> io::Result<()> {
    let mut text = value.to_string();
    if text.len() > MAX_OUT {
        text = json!({ "id": value["id"], "error": { "code": "too_large", "message": "ответ слишком большой" } }).to_string();
    }
    output.write_all(&(text.len() as u32).to_ne_bytes())?;
    output.write_all(text.as_bytes())?;
    output.flush()
}

/// Ответ на одно сообщение расширения. `ask` обращается к приложению.
async fn handle<F, Fut>(raw: &[u8], ask: F) -> Value
where
    F: FnOnce(String, Value) -> Fut,
    Fut: std::future::Future<Output = io::Result<Result<Value, (String, String)>>>,
{
    let error = |id: &Value, code: &str, message: &str| json!({ "id": id, "error": { "code": code, "message": message } });
    let Ok(msg) = serde_json::from_slice::<Value>(raw) else {
        return error(&Value::Null, "invalid", "сообщение не JSON");
    };
    let id = msg.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = msg.get("method").and_then(Value::as_str).filter(|m| m.starts_with("browser.")) else {
        return error(&id, "denied", "расширению доступны только методы browser.*");
    };
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    match ask(method.to_owned(), params).await {
        Err(_) => error(&id, "not_running", "Arsenal не запущен"),
        Ok(Ok(v)) => json!({ "id": id, "ok": v }),
        Ok(Err((code, message))) => error(&id, &code, &message),
    }
}

fn main() {
    // Браузер передаёт аргументами адрес расширения и окно; они не нужны.
    let endpoint = match std::env::var("ARSENAL_BROWSER_SERVICE").ok().filter(|s| !s.is_empty()) {
        Some(e) => e,
        None => match service::browser_endpoint() {
            Ok(e) => e,
            Err(e) => {
                eprintln!("arsenal-browser-host: {e}");
                std::process::exit(1);
            }
        },
    };
    let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("arsenal-browser-host: {e}");
            std::process::exit(1);
        }
    };
    let (mut stdin, mut stdout) = (io::stdin().lock(), io::stdout().lock());
    loop {
        let raw = match read_message(&mut stdin) {
            Ok(Some(raw)) => raw,
            Ok(None) => break,
            Err(e) => {
                eprintln!("arsenal-browser-host: {e}");
                break;
            }
        };
        let answer = runtime.block_on(handle(&raw, |m, p| {
            let endpoint = endpoint.clone();
            async move { service::request(&endpoint, &m, p).await }
        }));
        if write_message(&mut stdout, &answer).is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(text: &str) -> Vec<u8> {
        let mut out = (text.len() as u32).to_ne_bytes().to_vec();
        out.extend_from_slice(text.as_bytes());
        out
    }

    #[test]
    fn frames_round_trip() {
        let mut input = io::Cursor::new([frame("{\"a\":1}"), frame("{}")].concat());
        assert_eq!(read_message(&mut input).unwrap().unwrap(), b"{\"a\":1}");
        assert_eq!(read_message(&mut input).unwrap().unwrap(), b"{}");
        assert!(read_message(&mut input).unwrap().is_none());

        let mut out = Vec::new();
        write_message(&mut out, &json!({ "id": 1, "ok": true })).unwrap();
        assert_eq!(read_message(&mut io::Cursor::new(out)).unwrap().unwrap(), br#"{"id":1,"ok":true}"#);

        let huge = (MAX_IN as u32 + 1).to_ne_bytes().to_vec();
        assert!(read_message(&mut io::Cursor::new(huge)).is_err());
    }

    #[tokio::test]
    async fn only_browser_methods_pass() {
        let never = |_: String, _: Value| async { panic!("в приложение ничего не должно уйти") };
        assert_eq!(handle(br#"{"id":7,"method":"entries.secret","params":{}}"#, never).await["error"]["code"], "denied");
        assert_eq!(handle(b"not json", |_, _| async { Ok(Ok(Value::Null)) }).await["error"]["code"], "invalid");

        let ok = handle(br#"{"id":"x","method":"browser.status"}"#, |m, _| async move {
            assert_eq!(m, "browser.status");
            Ok(Ok(json!({ "state": "locked" })))
        })
        .await;
        assert_eq!(ok, json!({ "id": "x", "ok": { "state": "locked" } }));

        let down = handle(br#"{"id":1,"method":"browser.status"}"#, |_, _| async { Err(io::ErrorKind::NotFound.into()) }).await;
        assert_eq!(down["error"]["code"], "not_running");
    }
}
