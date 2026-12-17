use std::collections::HashMap;

use arsenal_core::{
    model::{EntryView, Kind, S_PRIVATE_KEY},
    sshkey,
    vault::Vault,
};
use uuid::Uuid;

use crate::{ImportItem, common::url_host};

/// Поиск дублей: ключ по отпечатку, сервер по хосту, порту и пользователю, переменные окружения с адресом
/// (проект GitLab) по названию и адресу, остальное по логину и адресу.
/// Записи из корзины не учитываются.
#[derive(Default)]
pub struct DuplicateIndex {
    fingerprints: HashMap<String, Uuid>,
    servers: HashMap<(String, u16, String), Uuid>,
    hosts: HashMap<(String, u16), Uuid>,
    logins: HashMap<(String, String), Uuid>,
    envs: HashMap<(String, String), Uuid>,
}

impl DuplicateIndex {
    /// `fingerprints` дополняет поле `fingerprint` записей, см. [`vault_fingerprints`].
    pub fn new(entries: &[EntryView], fingerprints: impl IntoIterator<Item = (Uuid, String)>) -> Self {
        let mut x = Self::default();
        let mut live = std::collections::HashSet::new();
        for e in entries.iter().filter(|e| !e.trashed) {
            live.insert(e.id);
            if let Some(f) = e.attrs.get("fingerprint") {
                x.fingerprints.entry(f.clone()).or_insert(e.id);
            }
            if let Some((host, port)) = server(e.kind, |n| e.attrs.get(n)) {
                x.hosts.entry((host.clone(), port)).or_insert(e.id);
                x.servers.entry((host, port, e.username.to_lowercase())).or_insert(e.id);
            }
            if let Some(k) = login(&e.username, &e.url) {
                x.logins.entry(k).or_insert(e.id);
            }
            if let Some(k) = env(e.kind, &e.title, &e.url) {
                x.envs.entry(k).or_insert(e.id);
            }
        }
        for (id, f) in fingerprints {
            if live.contains(&id) {
                x.fingerprints.entry(f).or_insert(id);
            }
        }
        x
    }

    pub fn find(&self, i: &ImportItem) -> Option<Uuid> {
        if let Some(f) = i.patch.attrs.get("fingerprint") {
            return self.fingerprints.get(f).copied();
        }
        let user = i.patch.username.as_deref().unwrap_or("");
        if let Some((host, port)) = server(i.kind, |n| i.patch.attrs.get(n)) {
            // В known_hosts пользователя нет, такой сервер совпадает с любым на том же адресе.
            return if user.is_empty() {
                self.hosts.get(&(host, port)).copied()
            } else {
                self.servers.get(&(host, port, user.to_lowercase())).copied()
            };
        }
        let url = i.patch.url.as_deref().unwrap_or("");
        let same_env = env(i.kind, i.patch.title.as_deref().unwrap_or(""), url).and_then(|k| self.envs.get(&k).copied());
        if same_env.is_some() {
            return same_env;
        }
        self.logins.get(&login(user, url)?).copied()
    }
}

fn server<'a>(kind: Kind, attr: impl Fn(&str) -> Option<&'a String>) -> Option<(String, u16)> {
    let host = attr("host").filter(|h| kind == Kind::Server && !h.is_empty())?;
    Some((host.to_lowercase(), attr("port").and_then(|p| p.parse().ok()).unwrap_or(22)))
}

/// Набор переменных из сервиса: тот же проект и та же среда. Файл `.env` адреса не имеет и дублем не считается.
fn env(kind: Kind, title: &str, url: &str) -> Option<(String, String)> {
    (kind == Kind::Env && !title.is_empty() && !url.is_empty())
        .then(|| (title.to_lowercase(), url.trim_end_matches('/').to_lowercase()))
}

/// Схема, регистр хоста и косая черта в конце значения не имеют.
fn login(user: &str, url: &str) -> Option<(String, String)> {
    if user.is_empty() || url.is_empty() {
        return None;
    }
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = url_host(url);
    let path = rest.strip_prefix(host).unwrap_or("").trim_end_matches('/');
    Some((user.to_lowercase(), format!("{}{path}", host.to_lowercase())))
}

/// Отпечатки ключей, у которых поле `fingerprint` не заполнено.
pub fn vault_fingerprints(vault: &Vault) -> Vec<(Uuid, String)> {
    let missing = |e: &EntryView| e.kind == Kind::SshKey && !e.attrs.contains_key("fingerprint");
    vault
        .entries()
        .iter()
        .filter(|e| missing(e))
        .filter_map(|e| {
            let key = sshkey::parse(&vault.secret(e.id, S_PRIVATE_KEY).ok()?, None).ok()?;
            Some((e.id, sshkey::info(&key).ok()?.fingerprint))
        })
        .collect()
}
