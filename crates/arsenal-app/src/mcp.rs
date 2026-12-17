//! Сервер MCP (Streamable HTTP без состояния) на 127.0.0.1.

use std::{net::Ipv4Addr, sync::Arc};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use serde_json::{Value, json};

use crate::{
    app::App,
    error::{ApiError, Result},
    policy::{Agent, Operation},
};

const VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];

impl App {
    /// Перезапускает сервер согласно настройкам. Порт занимается синхронно, чтобы ошибка сразу дошла до владельца.
    pub(crate) fn restart_mcp(self: &Arc<Self>) -> Result<()> {
        let mut slot = self.mcp.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(task) = slot.take() {
            task.abort();
        }
        let s = self.settings();
        if !s.mcp_enabled {
            return Ok(());
        }
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, s.mcp_port))
            .and_then(|l| l.set_nonblocking(true).map(|_| l))
            .and_then(tokio::net::TcpListener::from_std);
        let listener = match listener {
            Ok(l) => l,
            Err(e) => {
                self.host.notify("Arsenal", &format!("Порт {} для агентов ИИ занят", s.mcp_port));
                return Err(ApiError::new("io", format!("не удалось открыть порт {}: {e}", s.mcp_port)));
            }
        };
        let state = Http { app: Arc::downgrade(self), port: s.mcp_port };
        let router = Router::new().route("/mcp", post(handle)).layer(DefaultBodyLimit::max(256 * 1024)).with_state(state);
        *slot = Some(tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        }));
        Ok(())
    }
}

#[derive(Clone)]
struct Http {
    app: std::sync::Weak<App>,
    port: u16,
}

async fn handle(State(http): State<Http>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(app) = http.app.upgrade() else { return StatusCode::SERVICE_UNAVAILABLE.into_response() };
    let text = |name| headers.get(name).and_then(|v| v.to_str().ok());
    // Защита от DNS rebinding и запросов со страниц в браузере.
    let host = text(header::HOST).unwrap_or("");
    let local = [format!("127.0.0.1:{}", http.port), format!("localhost:{}", http.port)];
    if !local.iter().any(|h| h == host) || headers.contains_key(header::ORIGIN) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let token = text(header::AUTHORIZATION).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
    let agent = match app.agent_login(token) {
        Ok(a) => a,
        Err(e) => {
            let code = match e.code {
                "locked" => StatusCode::SERVICE_UNAVAILABLE,
                "throttled" => StatusCode::TOO_MANY_REQUESTS,
                _ => StatusCode::UNAUTHORIZED,
            };
            return (code, Json(json!({ "error": e.message }))).into_response();
        }
    };
    let Ok(request) = serde_json::from_slice::<Value>(&body) else {
        return Json(rpc_error(Value::Null, -32700, "неверный JSON")).into_response();
    };
    let id = request.get("id").cloned();
    let Some(method) = request.get("method").and_then(Value::as_str) else {
        return Json(rpc_error(id.unwrap_or(Value::Null), -32600, "неверный запрос")).into_response();
    };
    // Уведомления ответа не требуют.
    let Some(id) = id else { return StatusCode::ACCEPTED.into_response() };
    let params = request.get("params").cloned().unwrap_or(Value::Null);
    let result = match method {
        "initialize" => {
            let asked = params["protocolVersion"].as_str().unwrap_or("");
            let version = if VERSIONS.contains(&asked) { asked } else { VERSIONS[0] };
            json!({
                "protocolVersion": version,
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "arsenal", "version": env!("CARGO_PKG_VERSION") },
                "instructions": "Arsenal выполняет команды на серверах владельца и не раскрывает ключи. \
                    Часть операций требует подтверждения владельца и может занять до двух минут.",
            })
        }
        "ping" => json!({}),
        "tools/list" => json!({ "tools": tools(&agent) }),
        "tools/call" => {
            let name = params["name"].as_str().unwrap_or("").to_owned();
            let (text, is_error) = match app.agent_tool(agent, &name, params["arguments"].clone()).await {
                Ok(t) => (t, false),
                Err(e) => (e.message, true),
            };
            json!({ "content": [{ "type": "text", "text": text }], "isError": is_error })
        }
        _ => return Json(rpc_error(id, -32601, "метод не поддерживается")).into_response(),
    };
    Json(json!({ "jsonrpc": "2.0", "id": id, "result": result })).into_response()
}

fn rpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// Агент видит только те инструменты, которые ему разрешены.
fn tools(agent: &Agent) -> Vec<Value> {
    let field = |text: &str| json!({ "type": "string", "description": text });
    let tool = |name: &str, about: &str, props: Value| {
        let required: Vec<&String> = props.as_object().into_iter().flatten().map(|(k, _)| k).collect();
        json!({ "name": name, "description": about,
            "inputSchema": { "type": "object", "properties": props, "required": required, "additionalProperties": false } })
    };
    let object = |text: &str| json!({ "type": "object", "description": text, "additionalProperties": { "type": "string" } });
    let mut list: Vec<Value> = agent
        .operations
        .iter()
        .flat_map(|op| match op {
            Operation::List => vec![tool("list_servers", "Список доступных серверов: имена и метки.", json!({}))],
            Operation::Exec => vec![tool(
                "run_command",
                "Выполняет одну команду на сервере по SSH и возвращает код выхода и вывод. Секреты в выводе скрыты.",
                json!({ "server": field("Имя или id сервера"), "command": field("Команда в одну строку") }),
            )],
            Operation::Sign => vec![tool(
                "sign_data",
                "Подписывает данные SSH-ключом в формате SSHSIG с назначением, которое разрешил владелец.",
                json!({ "key": field("Имя или id ключа"), "namespace": field("Назначение, например git"), "data": field("Текст") }),
            )],
            Operation::Secret => vec![tool(
                "get_secret",
                "Возвращает значение поля, если владелец явно разрешил показывать это поле записи. Какие поля можно получить, показывает list_accounts.",
                json!({ "entry": field("Имя или id записи"), "field": field("Имя поля") }),
            )],
            Operation::Auth => {
                let mut request = tool(
                    "http_request",
                    "Запрос к сервису учётной записи от имени владельца. Arsenal сам подставляет вход (токен, пароль или ключ API): \
                     агент его не видит. Адрес сервиса задан в записи, агент указывает только путь. Перенаправления не выполняются, \
                     секреты в ответе скрыты. Запросы, которые что-то меняют, владелец подтверждает.",
                    json!({
                        "account": field("Имя или id учётной записи из list_accounts"),
                        "method": field("GET, HEAD, POST, PUT, PATCH или DELETE"),
                        "path": field("Путь с параметрами, начиная с «/», например /api/v1/users?page=2"),
                        "headers": object("Дополнительные заголовки, кроме Authorization, Cookie и Host"),
                        "body": field("Тело запроса, например JSON"),
                    }),
                );
                request["inputSchema"]["required"] = json!(["account", "method", "path"]);
                let mut import = tool(
                    "import_gitlab_variables",
                    "Переносит переменные CI/CD проекта или группы GitLab в хранилище Arsenal. Запрос к GitLab выполняет Arsenal                      с токеном учётной записи, значения переменных агенту не передаются: в ответе только их число. Владелец                      подтверждает перенос. Создаются новые записи, существующие не меняются.",
                    json!({
                        "account": field("Имя или id учётной записи GitLab из list_accounts"),
                        "project": field("Путь проекта или группы, например group/project, или числовой id"),
                        "target": field("project (по умолчанию) или group"),
                    }),
                );
                import["inputSchema"]["required"] = json!(["account", "project"]);
                vec![
                    request,
                    import,
                    tool(
                        "get_totp",
                        "Текущий код 2FA учётной записи, если владелец разрешил. Код действует valid_for_seconds секунд.",
                        json!({ "account": field("Имя или id учётной записи") }),
                    ),
                ]
            }
        })
        .collect();
    // Список учётных записей нужен и для входа, и для секретов: показывается один раз.
    if agent.operations.iter().any(|o| matches!(o, Operation::Auth | Operation::Secret)) {
        list.insert(
            0,
            tool(
                "list_accounts",
                "Учётные записи, которые владелец открыл агенту, и что с каждой можно сделать (allowed). Секретов не содержит.",
                json!({}),
            ),
        );
    }
    list
}
