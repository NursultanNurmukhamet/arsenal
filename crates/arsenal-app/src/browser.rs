//! Расширение браузера: подбор записей по адресу страницы, заполнение и сохранение паролей.
//!
//! Расширение не хранит паролей. Оно спрашивает приложение через отдельный канал, доступный только
//! текущему пользователю, и получает пароль лишь для записи, адрес которой совпадает со страницей.
//! Совпадение проверяет ядро, а не расширение: страница не может выпросить чужую запись.

use arsenal_core::model::EntryView;

/// Схема, хост и порт адреса. Хост в нижнем регистре, без точки в конце.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// `None`: в записи адрес без схемы, например `example.com`.
    pub scheme: Option<String>,
    pub host: String,
    pub port: Option<u16>,
}

/// Разбирает адрес из записи или страницы. Без внешних зависимостей: нужны только схема, хост и порт.
pub fn origin(url: &str) -> Option<Origin> {
    let url = url.trim();
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (Some(s.to_ascii_lowercase()), r),
        None => (None, url),
    };
    if let Some(s) = &scheme
        && s != "http"
        && s != "https"
    {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, tail) = v6.split_once(']')?;
        (format!("[{}]", h.to_ascii_lowercase()), tail.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_ascii_lowercase(), Some(p)),
            None => (authority.to_ascii_lowercase(), None),
        }
    };
    let host = host.trim_end_matches('.').to_owned();
    if host.is_empty() || host.contains(char::is_whitespace) {
        return None;
    }
    let port = match port.filter(|p| !p.is_empty()) {
        Some(p) => Some(p.parse::<u16>().ok()?),
        None => None,
    };
    // Порт по умолчанию не отличает адреса: https://a и https://a:443 одно и то же.
    let port = match (scheme.as_deref(), port) {
        (Some("https"), Some(443)) | (Some("http"), Some(80)) => None,
        (_, p) => p,
    };
    Some(Origin { scheme, host, port })
}

/// Подходит ли запись с адресом `entry` для страницы `page`.
///
/// - страница только http или https;
/// - запись https не отдаётся странице http: иначе подменённая сеть получила бы пароль;
/// - запись без схемы считается https; по http она подходит только IP-адресу и `localhost`,
///   где https обычно нет;
/// - хост страницы совпадает с хостом записи, `www.` не различается;
/// - поддомены подходят, только если владелец написал это явно: `*.example.com`. Сам по себе
///   `example.com` поддоменам не отдаётся: на них бывают чужие страницы (хостинг, песочницы);
/// - IP-адреса только точно;
/// - порт, если он есть в записи или на странице, должен совпадать.
pub fn matches(entry: &str, page: &str) -> bool {
    relation(entry, page).is_some()
}

/// Запись относится именно к этому хосту, а не к домену выше через `*.`.
/// Только такую запись страница может предложить обновить.
pub fn matches_exactly(entry: &str, page: &str) -> bool {
    relation(entry, page) == Some(Relation::Exact)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Relation {
    Exact,
    Wildcard,
}

fn is_ip(host: &str) -> bool {
    host.starts_with('[') || host.parse::<std::net::Ipv4Addr>().is_ok()
}

fn relation(entry: &str, page: &str) -> Option<Relation> {
    let (e, p) = (origin(entry)?, origin(page)?);
    let page_scheme = p.scheme.as_deref()?;
    if p.host.contains('*') {
        return None;
    }
    let local = |h: &str| is_ip(h) || h == "localhost";
    let https_only = match e.scheme.as_deref() {
        Some("https") => true,
        Some(_) => false,
        None => !local(&e.host),
    };
    if https_only && page_scheme != "https" {
        return None;
    }
    if e.port != p.port {
        return None;
    }
    if let Some(parent) = e.host.strip_prefix("*.") {
        // Звёздочка только целой меткой слева и только над доменом из двух и более меток.
        if parent.contains('*') || !parent.contains('.') || is_ip(parent) || is_ip(&p.host) {
            return None;
        }
        return (p.host == parent || p.host.ends_with(&format!(".{parent}"))).then_some(Relation::Wildcard);
    }
    if e.host.contains('*') {
        return None;
    }
    if is_ip(&e.host) || is_ip(&p.host) {
        return (e.host == p.host).then_some(Relation::Exact);
    }
    let bare = |h: &str| h.strip_prefix("www.").unwrap_or(h).to_owned();
    (bare(&e.host) == bare(&p.host)).then_some(Relation::Exact)
}

/// Поле записи с дополнительными адресами: через пробел, запятую или с новой строки.
pub const EXTRA: &str = "urls";
/// Поля «Дополнительные адреса» из KeePassXC: `KP2A_URL`, `KP2A_URL_1` и далее.
const KEEPASSXC: &str = "KP2A_URL";
/// Больше адресов из одной записи не читается.
const MAX_ADDRESSES: usize = 64;

/// Все адреса записи: основной, затем дополнительные.
///
/// Одна учётная запись (LDAP, SSO) подходит многим сайтам. Каждый адрес проверяется теми же
/// правилами, что и основной, поэтому список не расширяет доступ шире перечисленных хостов.
pub fn addresses(e: &EntryView) -> Vec<&str> {
    let split = |c: char| c.is_whitespace() || c == ',' || c == ';';
    let extra = e.attrs.get(EXTRA).into_iter().flat_map(move |v| v.split(split));
    // В поле KeePassXC ровно один адрес: запятая в нём часть адреса, а не разделитель.
    let foreign = e.attrs.iter().filter(|(k, _)| k.starts_with(KEEPASSXC)).map(|(_, v)| v.as_str());
    std::iter::once(e.url.as_str())
        .chain(extra)
        .chain(foreign)
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .take(MAX_ADDRESSES)
        .collect()
}

/// Подходит ли странице хотя бы один адрес записи.
pub fn entry_matches(e: &EntryView, page: &str) -> bool {
    addresses(e).into_iter().any(|a| matches(a, page))
}

/// То же, но без адресов с `*.`: только такую запись страница может предложить обновить.
pub fn entry_matches_exactly(e: &EntryView, page: &str) -> bool {
    addresses(e).into_iter().any(|a| matches_exactly(a, page))
}

/// Название новой записи по адресу страницы: хост без `www.`.
pub fn title_for(page: &str) -> String {
    origin(page).map_or_else(String::new, |o| {
        let host = o.host.strip_prefix("www.").unwrap_or(&o.host).to_owned();
        match o.port {
            Some(p) => format!("{host}:{p}"),
            None => host,
        }
    })
}

/// Адрес для новой записи: схема, хост и порт страницы, без пути и параметров (в них бывают токены).
pub fn url_for(page: &str) -> String {
    origin(page).map_or_else(String::new, |o| {
        let scheme = o.scheme.unwrap_or_else(|| "https".into());
        match o.port {
            Some(p) => format!("{scheme}://{}:{p}", o.host),
            None => format!("{scheme}://{}", o.host),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_origins() {
        let o = origin("HTTPS://User:pw@Example.COM.:8443/path?q#x").unwrap();
        assert_eq!((o.scheme.as_deref(), o.host.as_str(), o.port), (Some("https"), "example.com", Some(8443)));
        assert_eq!(origin("http://10.20.30.40:3000/login").unwrap().port, Some(3000));
        assert_eq!(origin("https://example.com:443").unwrap().port, None);
        assert_eq!(origin("example.com").unwrap().scheme, None);
        assert_eq!(origin("http://[::1]:8080/").unwrap().host, "[::1]");
        for bad in [
            "",
            "ftp://example.com",
            "javascript:alert(1)",
            "https://",
            "https://exa mple.com",
            "http://host:99999",
            "file:///etc/passwd",
        ] {
            assert!(origin(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn entry_addresses() {
        let attrs = [
            ("urls", "jira.corp.example,wiki.corp.example;\n  *.apps.corp.example ,, http://10.20.30.40:8080"),
            ("KP2A_URL", "https://mail.corp.example/?a=1,2"),
            ("KP2A_URL_1", " https://vpn.corp.example "),
            ("other", "https://evil.net"),
        ];
        let e = EntryView {
            id: uuid::Uuid::nil(),
            kind: arsenal_core::model::Kind::Password,
            title: "LDAP".into(),
            username: "anna".into(),
            url: "https://gitlab.corp.example".into(),
            notes: String::new(),
            tags: vec![],
            group: uuid::Uuid::nil(),
            favorite: false,
            color: None,
            expires: None,
            attrs: attrs.into_iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect(),
            secrets: vec![],
            attachments: vec![],
            created: None,
            modified: None,
            history: 0,
            trashed: false,
        };
        assert_eq!(
            addresses(&e),
            [
                "https://gitlab.corp.example",
                "jira.corp.example",
                "wiki.corp.example",
                "*.apps.corp.example",
                "http://10.20.30.40:8080",
                "https://mail.corp.example/?a=1,2",
                "https://vpn.corp.example",
            ]
        );
        for page in [
            "https://wiki.corp.example/",
            "https://a.apps.corp.example/",
            "https://mail.corp.example/",
            "http://10.20.30.40:8080/x",
        ] {
            assert!(entry_matches(&e, page), "{page}");
        }
        for page in ["https://evil.net/", "http://jira.corp.example/", "https://corp.example/", "https://x.jira.corp.example/"] {
            assert!(!entry_matches(&e, page), "{page}");
        }
        // Адрес с `*.` показывает запись, но обновить её страница поддомена не может.
        assert!(!entry_matches_exactly(&e, "https://a.apps.corp.example/"));
        assert!(entry_matches_exactly(&e, "https://jira.corp.example/"));
    }

    #[test]
    fn matching_rules() {
        assert!(matches("https://example.com", "https://example.com/login"));
        assert!(matches("https://example.com", "https://www.example.com/"));
        assert!(matches("https://www.example.com", "https://example.com/"));
        assert!(matches("example.com", "https://example.com/"));
        // Поддомены сами по себе не подходят: на них бывают чужие страницы.
        assert!(!matches("https://example.com", "https://login.example.com/"));
        assert!(!matches("https://example.com", "https://user-content.example.com/"));
        assert!(!matches("https://login.example.com", "https://example.com/"));
        // Явное разрешение поддоменов.
        assert!(matches("https://*.example.com", "https://login.example.com/"));
        assert!(matches("https://*.example.com", "https://a.b.example.com/"));
        assert!(matches("*.example.com", "https://example.com/"));
        assert!(!matches("https://*.example.com", "https://notexample.com/"));
        assert!(!matches("https://*.example.com", "http://login.example.com/"));
        assert!(!matches("https://*.com", "https://example.com/"));
        assert!(!matches("https://*", "https://example.com/"));
        assert!(!matches("https://a.*.com", "https://a.example.com/"));
        assert!(!matches("https://*.0.0.1", "https://10.0.0.1/"));
        assert!(!matches("https://example.com", "https://*.example.com/"));
        // Похожие, но чужие домены.
        assert!(!matches("https://example.com", "https://example.com.evil.net/"));
        assert!(!matches("https://example.com", "https://notexample.com/"));
        assert!(!matches("https://example.com", "https://evil.net/?u=https://example.com"));
        // Понижение до http запрещено, запись без схемы считается https.
        assert!(!matches("https://example.com", "http://example.com/"));
        assert!(!matches("example.com", "http://example.com/"));
        assert!(matches("10.20.30.40:3000", "http://10.20.30.40:3000/"));
        assert!(matches("localhost:8080", "http://localhost:8080/"));
        // Внутренние сервисы по http с портом: порт обязателен и точен.
        assert!(matches("http://10.20.30.40:3000", "http://10.20.30.40:3000/login"));
        assert!(!matches("http://10.20.30.40:3000", "http://10.20.30.40:5065/"));
        assert!(!matches("http://10.20.30.40", "http://10.20.30.400/"));
        assert!(!matches("http://10.0.0.1", "http://1.10.0.0.1/"));
        assert!(!matches("https://example.com:8443", "https://example.com/"));
        // Страница не http(s) не получает ничего.
        assert!(!matches("example.com", "chrome-extension://abc/"));
        assert!(!matches("", "https://example.com/"));
    }

    #[test]
    fn exact_relation() {
        assert!(matches_exactly("https://example.com", "https://www.example.com/"));
        assert!(!matches_exactly("https://*.example.com", "https://login.example.com/"));
        assert!(!matches_exactly("https://*.example.com", "https://example.com/"));
        assert!(!matches_exactly("https://example.com", "https://login.example.com/"));
    }

    #[test]
    fn new_entry_names() {
        assert_eq!(title_for("https://www.github.com/login?return=/x"), "github.com");
        assert_eq!(title_for("http://10.20.30.40:5065/"), "10.20.30.40:5065");
        assert_eq!(url_for("https://github.com/session?token=secret"), "https://github.com");
        assert_eq!(url_for("http://10.20.30.40:5065/a"), "http://10.20.30.40:5065");
    }
}
