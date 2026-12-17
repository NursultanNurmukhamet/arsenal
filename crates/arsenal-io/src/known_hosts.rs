//! known_hosts: список серверов без пользователей.

use std::collections::HashMap;

use arsenal_core::model::Kind;

use crate::{
    Input, Parsed, Source,
    common::{self, MAX_ITEMS, error_item, item, parse_address, parsed},
    error::{Error, Result},
};

pub fn parse(input: &Input) -> Result<Parsed> {
    let text = common::text(input.bytes)?;
    let mut items = vec![];
    let mut seen: HashMap<(String, u16), usize> = HashMap::new();
    let mut hashed = 0;
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // @revoked и @cert-authority описывают не конкретный сервер.
        if line.starts_with('@') {
            continue;
        }
        if items.len() >= MAX_ITEMS {
            return Err(Error::TooLarge("слишком много строк".into()));
        }
        let mut words = line.split_whitespace();
        let names = words.next().unwrap_or("");
        if names.starts_with('|') {
            hashed += 1;
            continue;
        }
        if words.clone().count() < 2 {
            items.push(error_item(Kind::Server, format!("Строка {}", n + 1), "неверная строка known_hosts"));
            continue;
        }
        let all: Vec<&str> = names.split(',').filter(|h| !h.is_empty() && !h.contains(['*', '?', '!'])).collect();
        let Some(first) = all.first() else { continue };
        let Some(a) = parse_address(first) else {
            items.push(error_item(Kind::Server, format!("Строка {}", n + 1), "недопустимое имя хоста"));
            continue;
        };
        // У одного сервера обычно несколько ключей разных типов.
        let key = (a.host.to_lowercase(), a.port.unwrap_or(22));
        if seen.contains_key(&key) {
            continue;
        }
        seen.insert(key, items.len());
        let mut i = item(Kind::Server);
        i.patch.title = Some(a.host.clone());
        i.server_from(&a);
        if all.len() > 1 {
            i.note(&format!("Другие имена: {}", all[1..].join(", ")));
        }
        items.push(i);
    }
    if hashed > 0 {
        items.push(error_item(
            Kind::Server,
            "Скрытые имена",
            format!("строк с хешированными именами: {hashed}; восстановить имена нельзя"),
        ));
    }
    Ok(parsed(Source::KnownHosts, items))
}
