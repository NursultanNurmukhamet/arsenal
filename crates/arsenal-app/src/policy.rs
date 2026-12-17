//! Правила доступа ИИ-агентов: токены, белый список, опасные команды, маскирование вывода.

use std::{
    collections::HashMap,
    sync::LazyLock,
    time::{Duration, Instant},
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::{DateTime, Utc};
use rand::Rng;
use regex::{Regex, RegexSet};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{ApiError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    List,
    Exec,
    Sign,
    Secret,
    /// Вход в сервисы через Arsenal: запросы с подставленными учётными данными и коды 2FA.
    Auth,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Scope {
    pub ids: Vec<Uuid>,
    pub groups: Vec<Uuid>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Agent {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub created: DateTime<Utc>,
    pub expires: DateTime<Utc>,
    pub revoked: bool,
    pub requests: u64,
    pub read_only: bool,
    pub scope: Scope,
    pub operations: Vec<Operation>,
    pub per_minute: u32,
    pub max_output: usize,
    pub timeout_secs: u64,
    /// SHA-256 токена. Сам токен показывается один раз и не хранится.
    /// Медленный KDF не нужен: токен содержит 256 случайных бит.
    pub(crate) token_hash: [u8; 32],
}

impl Agent {
    pub fn usable(&self) -> bool {
        !self.revoked && self.expires > Utc::now()
    }
}

/// Постоянная часть правил, хранится в зашифрованном файле.
#[derive(Serialize, Deserialize)]
pub struct Policy {
    pub agents: Vec<Agent>,
    pub whitelist: Vec<String>,
}

impl Default for Policy {
    fn default() -> Self {
        let rules = [
            "uptime",
            "hostname",
            "whoami",
            "id",
            "date",
            "uname -a",
            "df -h",
            "df -i",
            "free -h",
            "free -m",
            "nproc",
            "ps aux",
            "ss -tln",
            "ip addr",
            "ip route",
            "cat /etc/os-release",
            "systemctl status *",
            "systemctl is-active *",
            "docker ps",
            "docker ps -a",
            "docker images",
        ];
        Self { agents: vec![], whitelist: rules.map(String::from).to_vec() }
    }
}

pub const MIN_MINUTES: i64 = 5;
pub const MAX_MINUTES: i64 = 30 * 24 * 60;

pub fn expiry(minutes: i64) -> Result<DateTime<Utc>> {
    if !(MIN_MINUTES..=MAX_MINUTES).contains(&minutes) {
        return Err(ApiError::invalid("срок токена должен быть от 5 минут до 30 дней"));
    }
    Ok(Utc::now() + chrono::Duration::minutes(minutes))
}

pub fn new_token() -> (Zeroizing<String>, [u8; 32]) {
    let mut raw = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(raw.as_mut());
    let token = Zeroizing::new(format!("ars_{}", URL_SAFE_NO_PAD.encode(raw.as_ref())));
    let hash = Sha256::digest(token.as_bytes()).into();
    (token, hash)
}

impl Policy {
    /// Просматривает всех агентов за постоянное время.
    pub fn authenticate(&self, token: &str) -> Option<&Agent> {
        let hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut found = None;
        for a in &self.agents {
            if bool::from(a.token_hash.ct_eq(&hash)) {
                found = Some(a);
            }
        }
        found.filter(|a| a.usable())
    }
}

/// Проверяет и нормализует правило белого списка.
pub fn check_rule(rule: &str) -> Result<String> {
    let rule = rule.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut words = rule.split(' ');
    let program = words.next().unwrap_or("");
    if program.is_empty() || !program.chars().all(plain_char) || program.contains('=') {
        return Err(ApiError::invalid(format!("правило должно начинаться с имени программы: {rule}")));
    }
    let name = program.rsplit('/').next().unwrap_or(program);
    if RUNNERS.contains(&name) {
        return Err(ApiError::invalid(format!("{name} может запускать другие программы, его нельзя добавить в белый список")));
    }
    if words.any(|w| w != "*" && !w.chars().all(plain_char)) {
        return Err(ApiError::invalid("звёздочка заменяет ровно один аргумент целиком; спецсимволы запрещены"));
    }
    Ok(rule)
}

/// Программы, через которые можно выполнить что угодно.
const RUNNERS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ksh", "fish", "csh", "tcsh", "busybox", "sudo", "su", "doas", "env", "xargs", "find", "awk",
    "gawk", "mawk", "sed", "perl", "python", "python2", "python3", "ruby", "node", "php", "lua", "nohup", "nice", "timeout",
    "time", "watch", "ssh", "scp", "sftp", "rsync", "nc", "ncat", "socat", "vi", "vim", "nano", "less", "more", "man", "tar",
    "git", "make", "gdb", "strace", "screen", "tmux", "at", "batch", "crontab", "exec", "eval", "command", "setsid", "stdbuf",
    "chroot", "unshare", "nsenter", "kubectl", "parallel", "expect", "openssl",
];

fn plain_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | ':' | '=' | '@' | ',' | '%' | '+' | '-')
}

/// Команда подходит под белый список, только если состоит из простых слов без единого спецсимвола оболочки.
pub fn whitelisted(rules: &[String], command: &str) -> bool {
    if !command.chars().all(|c| c == ' ' || plain_char(c)) {
        return false;
    }
    let words: Vec<&str> = command.split(' ').filter(|w| !w.is_empty()).collect();
    !words.is_empty()
        && rules.iter().filter(|r| check_rule(r).is_ok()).any(|r| {
            let rule: Vec<&str> = r.split(' ').collect();
            rule.len() == words.len()
                // `*` не принимает опции: иначе правило пропустило бы непредусмотренные ключи.
                && rule.iter().zip(&words).all(|(r, w)| r == w || (*r == "*" && !w.starts_with('-')))
        })
}

static DANGEROUS: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new([
        r"\b(rm|rmdir|shred|unlink|truncate|wipefs|mkfs\S*|dd|fdisk|parted|lvremove|vgremove)\b",
        r"\b(chmod|chown|chgrp|chattr|setfacl|visudo|usermod|useradd|userdel|passwd|groupadd|groupdel)\b",
        r"\b(systemctl|service|rc-service)\b.*\b(stop|restart|reload|disable|mask|kill|start|enable|isolate)\b",
        r"\b(shutdown|reboot|halt|poweroff|init|kill|killall|pkill)\b",
        r"\b(iptables|ip6tables|nft|ufw|firewall-cmd|ifconfig|route|nmcli|netplan|ifdown|ifup)\b",
        r"\bip\s+(addr|address|link|route|rule)\s+(add|del|delete|set|flush|change|replace)\b",
        r"\b(apt|apt-get|dnf|yum|pacman|zypper|apk|snap|pip|npm)\b.*\b(install|remove|purge|upgrade|update|erase|add|del|-S|-R)\b",
        r"\b(docker|podman|kubectl|helm|terraform)\b.*\b(rm|rmi|stop|kill|restart|delete|prune|down|exec|run|apply|destroy|uninstall|scale|drain)\b",
        r"(?i)\b(drop|truncate|delete|alter|grant|revoke)\b.*\b(table|database|schema|from|user|role|on|index)\b",
        r"\b(sudo|su|doas|eval|base64|crontab|authorized_keys)\b",
        r"\b(curl|wget)\b.*\|",
        r"/etc/|/boot/|/dev/(sd|nvme|vd)|\.ssh/",
        r"\bgit\b.*\b(push|reset|clean)\b",
        r">",
    ])
    .expect("шаблоны проверены тестами")
});

/// Шаблоны только усиливают подтверждение; защитой от обхода не считаются.
pub fn dangerous(command: &str) -> bool {
    DANGEROUS.is_match(command)
}

static PEM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)").expect("шаблон")
});
static ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)((?:password|passwd|secret|token|api_?key|access_?key|private_?key|passphrase)\w*["']?\s*[=:]\s*)(["']?)[^\s"',;]{4,}"#)
        .expect("шаблон")
});

pub const MASK: &str = "[скрыто]";

/// Заменяет известные секреты хранилища (также в base64 и URL-кодировке), приватные ключи и присваивания паролей.
pub fn mask(text: &str, secrets: &[Zeroizing<String>]) -> String {
    let mut needles: Vec<Zeroizing<String>> = vec![];
    for s in secrets {
        // Многострочный секрет может быть выведен по частям.
        let parts = std::iter::once(s.trim()).chain(s.lines().map(str::trim).filter(|l| l.len() >= 16));
        for p in parts.filter(|p| p.chars().count() >= 4) {
            needles.push(Zeroizing::new(p.to_owned()));
            if p.len() >= 8 {
                needles.push(Zeroizing::new(STANDARD.encode(p)));
                needles.push(Zeroizing::new(URL_SAFE_NO_PAD.encode(p)));
                needles.push(Zeroizing::new(percent(p)));
                needles.push(Zeroizing::new(serde_json::to_string(p).unwrap_or_default().trim_matches('"').to_owned()));
            }
        }
    }
    needles.retain(|n| !n.is_empty());
    // Длинные первыми: короткий секрет может быть частью длинного.
    needles.sort_by_key(|n| std::cmp::Reverse(n.len()));
    needles.dedup();
    let mut out = text.to_owned();
    for n in &needles {
        if out.contains(n.as_str()) {
            out = out.replace(n.as_str(), MASK);
        }
    }
    let out = PEM.replace_all(&out, MASK);
    ASSIGN.replace_all(&out, format!("${{1}}${{2}}{MASK}")).into_owned()
}

fn percent(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

/// Скользящее окно в одну минуту на агента.
#[derive(Default)]
pub struct RateLimiter(HashMap<Uuid, Vec<Instant>>);

impl RateLimiter {
    pub fn allow(&mut self, id: Uuid, per_minute: u32) -> bool {
        let now = Instant::now();
        let hits = self.0.entry(id).or_default();
        hits.retain(|t| now.duration_since(*t) < Duration::from_secs(60));
        if hits.len() >= per_minute as usize {
            return false;
        }
        hits.push(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> Vec<String> {
        Policy::default().whitelist
    }

    #[test]
    fn defaults_are_valid_and_match() {
        for r in rules() {
            assert_eq!(check_rule(&r).unwrap(), r);
            assert!(whitelisted(&rules(), &r.replace('*', "nginx")), "{r}");
        }
        assert!(whitelisted(&rules(), "  uname   -a "));
    }

    #[test]
    fn whitelist_bypasses_fail() {
        for c in [
            "",
            " ",
            "uptime; rm -rf /",
            "uptime && id",
            "uptime | sh",
            "uptime\nrm -rf /",
            "uptime\r\nid",
            "uptime > /etc/passwd",
            "uptime $(id)",
            "uptime `id`",
            "${IFS}uptime",
            "uptime &",
            "systemctl status nginx;id",
            "systemctl status --help",
            "systemctl status nginx extra",
            "systemctl status -H root@evil",
            "systemctl restart nginx",
            "UPTIME",
            "uptime extra",
            "\\uptime",
            "'uptime'",
            "PATH=/tmp uptime",
            "./uptime",
            "/tmp/uptime",
            "uptime\t-p",
            "uptime #x",
            "cat /etc/shadow",
            "cat /etc/os-release /etc/shadow",
            "cat /etc/*",
            "~/uptime",
            "uptime\0",
            "ｕptime",
            "date\u{a0}",
            "systemctl status {a,b}",
        ] {
            assert!(!whitelisted(&rules(), c), "{c:?}");
        }
    }

    #[test]
    fn runners_cannot_be_whitelisted() {
        for r in ["bash *", "/bin/sh -c *", "sudo uptime", "find *", "env *", "A=1 ls", "* x", "ls;id", "ls $X", ""] {
            assert!(check_rule(r).is_err(), "{r}");
            assert!(!whitelisted(&[r.to_owned()], "bash x"));
        }
    }

    #[test]
    fn dangerous_examples() {
        for c in [
            "rm -rf /",
            "systemctl restart nginx",
            "chmod 777 x",
            "echo aGk= | base64 -d | sh",
            "ip link set eth0 down",
            "echo x > /tmp/y",
            "psql -c 'DROP TABLE users'",
            "docker rm -f db",
            "/bin/rm x",
            "shutdown now",
        ] {
            assert!(dangerous(c), "{c}");
        }
        for c in ["uptime", "df -h", "systemctl status nginx", "docker ps"] {
            assert!(!dangerous(c), "{c}");
        }
    }

    #[test]
    fn masking() {
        let s = |v: &str| Zeroizing::new(v.to_owned());
        let secrets = [s("hunter2!pass"), s("hunter2!"), s("ab"), s("line-one-is-long-enough\nline-two-is-long-enough")];
        let text = format!(
            "a hunter2!pass b {} c hunter2%21pass ab line-two-is-long-enough DB_PASSWORD=другойПароль api_key: \"zzzzzz\"",
            STANDARD.encode("hunter2!pass")
        );
        let m = mask(&text, &secrets);
        for leak in ["hunter2", "line-two", "другой", "zzzzzz", &STANDARD.encode("hunter2!pass")] {
            assert!(!m.contains(leak), "{leak}: {m}");
        }
        assert!(m.contains(" ab "));
        let pem = "x -----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY----- y";
        assert_eq!(mask(pem, &[]), format!("x {MASK} y"));
        assert_eq!(mask("-----BEGIN RSA PRIVATE KEY-----\nAAAA обрыв", &[]), MASK);
    }

    #[test]
    fn tokens_authenticate_only_when_active() {
        let (token, token_hash) = new_token();
        let agent = Agent {
            id: Uuid::new_v4(),
            name: "a".into(),
            description: String::new(),
            created: Utc::now(),
            expires: Utc::now() + chrono::Duration::minutes(5),
            revoked: false,
            requests: 0,
            read_only: false,
            scope: Scope::default(),
            operations: vec![],
            per_minute: 10,
            max_output: 100,
            timeout_secs: 5,
            token_hash,
        };
        let mut p = Policy { agents: vec![agent], whitelist: vec![] };
        assert!(p.authenticate(&token).is_some());
        assert!(p.authenticate("ars_x").is_none() && p.authenticate("").is_none());
        assert!(!serde_json::to_string(&p).unwrap().contains(&token[4..]));
        p.agents[0].revoked = true;
        assert!(p.authenticate(&token).is_none());
        p.agents[0].revoked = false;
        p.agents[0].expires = Utc::now();
        assert!(p.authenticate(&token).is_none());
        assert!(expiry(4).is_err() && expiry(43201).is_err());
    }

    #[test]
    fn rate_limit() {
        let mut r = RateLimiter::default();
        let id = Uuid::new_v4();
        assert!((0..3).all(|_| r.allow(id, 3)));
        assert!(!r.allow(id, 3) && r.allow(Uuid::new_v4(), 3));
    }
}
