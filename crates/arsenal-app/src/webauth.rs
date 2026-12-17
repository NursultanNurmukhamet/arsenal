//! Вход агента ИИ в сервис через Arsenal: запрос выполняет Arsenal и сам подставляет учётные данные.
//!
//! Агент называет запись, метод и путь. Адрес сервиса берётся из записи, поэтому учётные данные уходят
//! только на сервер, который указал владелец. Пароль или токен агент не видит: ни в запросе, ни в ответе
//! (ответ проходит через маскирование секретов).

use std::{collections::BTreeMap, time::Duration};

use arsenal_core::model::EntryView;
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    browser,
    error::{ApiError, Result},
};

pub const MAX_BODY: usize = 1024 * 1024;
/// Сколько символов тела показывается владельцу в окне подтверждения.
const SHOWN_BODY: usize = 4000;
const METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"];
/// Заголовки, которые агент задать не может: ими подменяют вход, адрес, метод или длину тела.
/// Кроме списка запрещены приставки `proxy-`, `sec-` и `x-forwarded-`.
const RESERVED: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "forwarded",
    "via",
    "expect",
    "keep-alive",
    "origin",
    // Сервер или прокси за ним выполнит другой метод или путь, а владелец одобрил и увидел в журнале не его.
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    "x-original-url",
    "x-original-uri",
    "x-rewrite-url",
    "x-original-host",
    "x-host",
    "x-real-ip",
    "x-client-ip",
];

/// Как Arsenal входит в сервис от имени владельца. Задаётся в записи атрибутом `ai_auth`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scheme {
    /// `Authorization: Bearer <секрет>`.
    Bearer,
    /// `Authorization: Basic base64(логин:пароль)`.
    Basic,
    /// Свой заголовок, например `X-API-Key: <секрет>`.
    Header(String),
}

impl Scheme {
    pub fn of(e: &EntryView) -> Result<Self> {
        match e.attrs.get("ai_auth").map(String::as_str).unwrap_or("bearer") {
            "bearer" | "" => Ok(Self::Bearer),
            "basic" => Ok(Self::Basic),
            "header" => {
                let name = e.attrs.get("ai_auth_header").map(|h| h.trim()).unwrap_or("");
                let lower = name.to_ascii_lowercase();
                if !valid_header_name(name) || (RESERVED.contains(&lower.as_str()) && lower != "authorization") {
                    return Err(ApiError::invalid("в записи не задано имя заголовка для входа"));
                }
                Ok(Self::Header(name.to_owned()))
            }
            _ => Err(ApiError::invalid("неизвестный способ входа в записи")),
        }
    }

    /// Поле записи с секретом: для `basic` пароль, иначе выбранное владельцем или первое секретное.
    pub fn field(&self, e: &EntryView) -> String {
        if *self == Self::Basic {
            return "Password".into();
        }
        e.attrs
            .get("ai_auth_field")
            .filter(|f| !f.is_empty())
            .cloned()
            .or_else(|| e.secrets.iter().find(|s| *s == "Password").cloned())
            .or_else(|| e.secrets.first().cloned())
            .unwrap_or_else(|| "Password".into())
    }

    /// Заголовок входа: имя и значение.
    pub fn header(&self, username: &str, secret: &str) -> (String, Zeroizing<String>) {
        match self {
            Self::Bearer => ("Authorization".into(), Zeroizing::new(format!("Bearer {secret}"))),
            Self::Basic => {
                let raw = Zeroizing::new(format!("{username}:{secret}"));
                ("Authorization".into(), Zeroizing::new(format!("Basic {}", STANDARD.encode(raw.as_bytes()))))
            }
            Self::Header(name) => (name.clone(), Zeroizing::new(secret.to_owned())),
        }
    }
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Проверенный запрос агента.
#[derive(Debug)]
pub struct Request {
    pub method: String,
    pub url: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

impl Request {
    /// Безопасные методы не меняют данных: они идут как команды из белого списка.
    pub fn safe(&self) -> bool {
        matches!(self.method.as_str(), "GET" | "HEAD")
    }

    /// Строка для журнала и ключ разрешения «на сеанс». В неё входит отпечаток заголовков и тела:
    /// одобрение одного запроса не распространяется на запрос с другим телом по тому же пути,
    /// а по журналу видно, что именно было отправлено, без самих данных.
    pub fn detail(&self) -> String {
        let mut out = format!("{} {}", self.method, self.path);
        if self.headers.is_empty() && self.body.is_none() {
            return out;
        }
        let mut h = Sha256::new();
        for (name, value) in &self.headers {
            h.update(name.to_ascii_lowercase().as_bytes());
            h.update([0]);
            h.update(value.as_bytes());
            h.update([0]);
        }
        h.update([1]);
        h.update(self.body.as_deref().unwrap_or("").as_bytes());
        let print: String = h.finalize().iter().take(8).map(|b| format!("{b:02x}")).collect();
        let size = self.body.as_ref().map_or(0, String::len);
        out.push_str(&format!(" [заголовков: {}, тело: {size} байт, sha256 {print}]", self.headers.len()));
        out
    }

    /// Что видит владелец в запросе подтверждения: метод, путь, заголовки и начало тела.
    pub fn shown(&self) -> String {
        let mut out = self.detail();
        for (name, value) in &self.headers {
            out.push_str(&format!("\n{name}: {value}"));
        }
        if let Some(body) = &self.body {
            let head: String = body.chars().take(SHOWN_BODY).collect();
            out.push_str("\n\n");
            out.push_str(&head);
            if head.len() < body.len() {
                out.push_str(&format!("\n[и ещё {} байт]", body.len() - head.len()));
            }
        }
        out
    }
}

/// Собирает запрос к адресу записи. Агент задаёт только путь: схему, хост и порт задал владелец.
pub fn build(
    e: &EntryView,
    method: &str,
    path: &str,
    headers: &BTreeMap<String, String>,
    body: Option<String>,
) -> Result<Request> {
    let method = method.trim().to_ascii_uppercase();
    if !METHODS.contains(&method.as_str()) {
        return Err(ApiError::invalid("метод: GET, HEAD, POST, PUT, PATCH или DELETE"));
    }
    let base = browser::url_for(&e.url);
    if base.is_empty() || !e.url.trim_start().to_ascii_lowercase().starts_with("http") {
        return Err(ApiError::invalid("в записи нет адреса http или https"));
    }
    // Путь начинается с одного «/» и не содержит управляющих символов: иначе можно сменить хост или
    // показать владельцу не тот запрос.
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.len() > 2048
        || path.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\' || c == '#')
    {
        return Err(ApiError::invalid("путь должен начинаться с «/», без пробелов и управляющих символов"));
    }
    let mut out = vec![];
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if !valid_header_name(name)
            || RESERVED.contains(&lower.as_str())
            || lower.starts_with("proxy-")
            || lower.starts_with("sec-")
            || lower.starts_with("x-forwarded-")
        {
            return Err(ApiError::invalid(format!("заголовок нельзя задать: {name}")));
        }
        if value.len() > 4096 || value.chars().any(|c| c.is_control()) {
            return Err(ApiError::invalid(format!("недопустимое значение заголовка {name}")));
        }
        out.push((name.clone(), value.clone()));
    }
    if body.as_ref().is_some_and(|b| b.len() > MAX_BODY) {
        return Err(ApiError::invalid("тело запроса больше 1 МБ"));
    }
    if body.is_some() && matches!(method.as_str(), "GET" | "HEAD") {
        return Err(ApiError::invalid("у GET и HEAD нет тела"));
    }
    Ok(Request { url: format!("{base}{path}"), path: path.to_owned(), method, headers: out, body })
}

/// Ответ сервиса до маскирования.
pub struct Response {
    pub status: u16,
    pub content_type: String,
    pub location: Option<String>,
    /// Заголовок `x-next-page`: номер следующей страницы списка, пустой на последней.
    pub next_page: Option<String>,
    pub body: String,
    /// Ответ длиннее `max_output`.
    pub truncated: bool,
    /// Чтение остановлено на пределе: в конце текста может стоять начало секрета.
    pub overflow: bool,
}

/// Выполняет запрос. Перенаправления не выполняются: учётные данные не уйдут на другой адрес.
///
/// Читается на `margin` байт больше предела: секрет на границе обрезки попадёт в текст целиком и будет
/// скрыт. До `max_output` текст обрезается уже после маскирования (см. `clip`).
pub async fn send(
    req: &Request,
    auth: (String, Zeroizing<String>),
    timeout: Duration,
    max_output: usize,
    margin: usize,
) -> Result<Response> {
    let limit = max_output.saturating_add(margin);
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .user_agent("Arsenal")
        .build()
        .map_err(ApiError::internal)?;
    let method = reqwest::Method::from_bytes(req.method.as_bytes()).map_err(ApiError::internal)?;
    let mut b = client.request(method, &req.url);
    for (k, v) in &req.headers {
        b = b.header(k, v);
    }
    let mut value = reqwest::header::HeaderValue::from_str(&auth.1)
        .map_err(|_| ApiError::invalid("секрет для входа содержит недопустимые символы"))?;
    value.set_sensitive(true);
    b = b.header(auth.0.as_str(), value);
    if let Some(body) = &req.body {
        b = b.body(body.clone());
    }
    let mut r = b.send().await.map_err(|e| {
        let why = if e.is_timeout() {
            "сервис не ответил вовремя"
        } else {
            "не удалось обратиться к сервису"
        };
        ApiError::new("io", why)
    })?;
    let header = |name: &str| r.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_owned);
    let (status, content_type, location) = (r.status().as_u16(), header("content-type").unwrap_or_default(), header("location"));
    let next_page = header("x-next-page");
    let mut bytes = vec![];
    let mut overflow = false;
    while let Some(chunk) = r.chunk().await.map_err(|_| ApiError::new("io", "ответ сервиса оборвался"))? {
        bytes.extend_from_slice(&chunk);
        if bytes.len() > limit {
            bytes.truncate(limit);
            overflow = true;
            break;
        }
    }
    let truncated = bytes.len() > max_output;
    let body = match std::str::from_utf8(&bytes) {
        Ok(t) => t.to_owned(),
        // Обрезка могла разрезать символ: последние байты отбрасываются.
        Err(e) if overflow && e.valid_up_to() + 4 >= bytes.len() => {
            String::from_utf8_lossy(&bytes[..e.valid_up_to()]).into_owned()
        }
        Err(_) => format!("[двоичные данные, {} байт]", bytes.len()),
    };
    Ok(Response { status, content_type, location, next_page, body, truncated, overflow })
}

/// Обрезает уже замаскированный ответ до `max` байт. Если чтение остановилось на пределе, сначала
/// отбрасывается хвост длиной `margin`: в нём могло остаться начало секрета, которое маскирование не узнало.
pub fn clip(mut masked: String, max: usize, margin: usize, overflow: bool) -> String {
    let cut = |s: &mut String, mut at: usize| {
        while !s.is_char_boundary(at) {
            at -= 1;
        }
        s.truncate(at);
    };
    if overflow {
        let at = masked.len().saturating_sub(margin);
        cut(&mut masked, at);
    }
    if masked.len() > max {
        cut(&mut masked, max);
    }
    masked
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(url: &str, attrs: &[(&str, &str)]) -> EntryView {
        EntryView {
            id: uuid::Uuid::nil(),
            kind: arsenal_core::model::Kind::Password,
            title: "api".into(),
            username: "bot".into(),
            url: url.into(),
            notes: String::new(),
            tags: vec![],
            group: uuid::Uuid::nil(),
            favorite: false,
            color: None,
            expires: None,
            attrs: attrs.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect(),
            secrets: vec!["Password".into()],
            attachments: vec![],
            created: None,
            modified: None,
            history: 0,
            trashed: false,
        }
    }

    #[test]
    fn requests_stay_on_the_owners_host() {
        let e = entry("https://api.example.com/v1/docs?x=1", &[]);
        let none = BTreeMap::new();
        let r = build(&e, "get", "/v1/users?page=2", &none, None).unwrap();
        assert_eq!((r.url.as_str(), r.method.as_str(), r.safe()), ("https://api.example.com/v1/users?page=2", "GET", true));
        for bad in ["v1", "//evil.net/x", "/a b", "/a\r\nHost: x", "/a#frag", "\\evil", "/a\\b"] {
            assert!(build(&e, "GET", bad, &none, None).is_err(), "{bad:?}");
        }
        assert!(build(&e, "TRACE", "/", &none, None).is_err());
        assert!(build(&e, "GET", "/", &none, Some("x".into())).is_err());
        assert!(build(&entry("", &[]), "GET", "/", &none, None).is_err());
        assert!(build(&entry("ftp://x", &[]), "GET", "/", &none, None).is_err());
        assert!(!build(&e, "DELETE", "/v1/users/7", &none, None).unwrap().safe());
    }

    #[test]
    fn agent_cannot_set_credentials_headers() {
        let e = entry("https://api.example.com", &[]);
        for name in [
            "Authorization",
            "cookie",
            "Host",
            "Proxy-Authorization",
            "Content-Length",
            "X-Forwarded-For",
            "X-Forwarded-Proto",
            "X-HTTP-Method-Override",
            "x-http-method",
            "X-Method-Override",
            "X-Original-URL",
            "X-Rewrite-URL",
            "X-Original-Host",
            "Origin",
            "Sec-Fetch-Site",
            "bad name",
        ] {
            let h = BTreeMap::from([(name.to_owned(), "v".to_owned())]);
            assert!(build(&e, "GET", "/", &h, None).is_err(), "{name}");
        }
        let h = BTreeMap::from([("Accept".to_owned(), "application/json\r\nX: y".to_owned())]);
        assert!(build(&e, "GET", "/", &h, None).is_err());
        let h = BTreeMap::from([("Accept".to_owned(), "application/json".to_owned())]);
        assert_eq!(build(&e, "GET", "/", &h, None).unwrap().headers.len(), 1);
    }

    #[test]
    fn owner_sees_and_approves_the_whole_request() {
        let e = entry("https://api.example.com", &[]);
        let none = BTreeMap::new();
        let a = build(&e, "POST", "/v1/users", &none, Some(r#"{"role":"reader"}"#.into())).unwrap();
        let b = build(&e, "POST", "/v1/users", &none, Some(r#"{"role":"admin"}"#.into())).unwrap();
        // Разрешение «на сеанс» привязано к detail: другое тело требует нового подтверждения.
        assert_ne!(a.detail(), b.detail());
        assert!(a.detail().starts_with("POST /v1/users [заголовков: 0, тело: 17 байт, sha256 "));
        assert!(!a.detail().contains("reader"), "тело в журнал не попадает");
        assert!(a.shown().contains(r#"{"role":"reader"}"#));
        let h = BTreeMap::from([("Content-Type".to_owned(), "text/plain".to_owned())]);
        let c = build(&e, "POST", "/v1/users", &h, Some(r#"{"role":"reader"}"#.into())).unwrap();
        assert_ne!(a.detail(), c.detail());
        assert!(c.shown().contains("Content-Type: text/plain"));
        // Запрос без тела и заголовков выглядит как раньше.
        assert_eq!(build(&e, "GET", "/v1/users", &none, None).unwrap().detail(), "GET /v1/users");
        let long = build(&e, "POST", "/x", &none, Some("я".repeat(5000))).unwrap();
        assert!(long.shown().ends_with("[и ещё 2000 байт]"));
    }

    #[test]
    fn clipping_drops_a_partial_secret() {
        // Чтение остановилось на пределе: хвост, где могло остаться начало секрета, отбрасывается.
        assert_eq!(clip("0123456789abcdSECR".into(), 10, 8, true), "0123456789");
        assert_eq!(clip("0123SECR".into(), 10, 6, true), "01");
        // Ответ прочитан целиком: только обрезка до предела.
        assert_eq!(clip("0123456789abcd".into(), 10, 8, false), "0123456789");
        assert_eq!(clip("короче".into(), 100, 8, false), "короче");
        assert_eq!(clip("привет".into(), 3, 0, false), "п");
    }

    #[test]
    fn schemes() {
        let basic = Scheme::of(&entry("https://a", &[("ai_auth", "basic")])).unwrap();
        assert_eq!(basic.header("bot", "pw").1.as_str(), "Basic Ym90OnB3");
        let bearer = Scheme::of(&entry("https://a", &[])).unwrap();
        assert_eq!(bearer.header("", "tok").1.as_str(), "Bearer tok");
        let custom = Scheme::of(&entry("https://a", &[("ai_auth", "header"), ("ai_auth_header", "X-API-Key")])).unwrap();
        assert_eq!(custom.header("", "k"), ("X-API-Key".into(), Zeroizing::new("k".into())));
        assert!(Scheme::of(&entry("https://a", &[("ai_auth", "header")])).is_err());
        assert!(Scheme::of(&entry("https://a", &[("ai_auth", "header"), ("ai_auth_header", "Cookie")])).is_err());
        assert!(Scheme::of(&entry("https://a", &[("ai_auth", "magic")])).is_err());
        let field = entry("https://a", &[("ai_auth_field", "token")]);
        assert_eq!(Scheme::Bearer.field(&field), "token");
        assert_eq!(Scheme::Basic.field(&field), "Password");
    }
}
