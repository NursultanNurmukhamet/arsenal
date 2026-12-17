//! Проверка здоровья: слабые и повторяющиеся пароли, старые ключи, сроки.

use std::collections::HashMap;

use arsenal_core::{
    model::{EntryView, Kind, S_PRIVATE_KEY},
    sshkey,
    vault::Vault,
};
use chrono::{Duration, Utc};
use serde::Serialize;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{ApiError, Result};

#[derive(Debug, Serialize)]
pub struct Issue {
    pub level: &'static str,
    pub code: &'static str,
    pub entry: Uuid,
    pub title: String,
    pub message: String,
    pub fix: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub score: u32,
    pub issues: Vec<Issue>,
}

pub fn strength(password: &str) -> (u8, f64) {
    // zxcvbn на очень длинных строках работает медленно; 100 символов достаточно для оценки.
    let head: String = password.chars().take(100).collect();
    let e = zxcvbn::zxcvbn(&head, &[]);
    (u8::from(e.score()), e.guesses_log10() * std::f64::consts::LOG2_10)
}

pub fn report(vault: &Vault) -> Report {
    let entries: Vec<EntryView> = vault.entries().into_iter().filter(|e| !e.trashed).collect();
    let mut issues = vec![];
    let mut same: HashMap<[u8; 32], Vec<&EntryView>> = HashMap::new();
    let now = Utc::now();
    for e in &entries {
        let mut add = |level, code, message: String, fix| {
            issues.push(Issue { level, code, entry: e.id, title: e.title.clone(), message, fix });
        };
        if matches!(e.kind, Kind::Password | Kind::Server)
            && let Ok(p) = vault.secret(e.id, "Password")
        {
            match strength(&p).0 {
                0 | 1 => add("critical", "weak_password", "Пароль легко подобрать".into(), Some("new_password")),
                2 => add("warning", "weak_password", "Пароль средней стойкости".into(), Some("new_password")),
                _ => {}
            }
            same.entry(Sha256::digest(p.as_bytes()).into()).or_default().push(e);
        }
        if e.kind == Kind::SshKey {
            let pass = vault.secret(e.id, "Password").ok();
            let parse = |t: Zeroizing<String>| {
                let pass = pass.as_ref().map(|p| p.as_str());
                sshkey::parse(&t, None).ok().or_else(|| arsenal_io::parse_key(&t, pass).ok())
            };
            let key = vault.secret(e.id, S_PRIVATE_KEY).ok().and_then(parse);
            if let Some(info) = key.and_then(|k| sshkey::info(&k).ok()) {
                if let Some(w) = info.weakness {
                    add("critical", "weak_key", w, Some("new_key"));
                }
                if !info.encrypted && pass.is_none() {
                    add("advice", "no_passphrase", "У ключа нет парольной фразы".into(), Some("edit"));
                }
            }
            if e.created.is_some_and(|c| now - c > Duration::days(365)) {
                add("warning", "old_key", "Ключу больше года".into(), Some("new_key"));
            }
        }
        if let Some(x) = e.expires {
            if x <= now {
                add("critical", "expired", "Срок действия истёк".into(), Some("edit"));
            } else if x - now < Duration::days(30) {
                add("warning", "expiring", format!("Срок истекает через {} дн.", (x - now).num_days().max(1)), Some("edit"));
            }
        }
    }
    for group in same.values().filter(|g| g.len() > 1) {
        for e in group {
            issues.push(Issue {
                level: "warning",
                code: "reused_password",
                entry: e.id,
                title: e.title.clone(),
                message: format!("Такой же пароль ещё в {} записях", group.len() - 1),
                fix: Some("new_password"),
            });
        }
    }
    let rank = |l: &str| ["critical", "warning", "advice"].iter().position(|x| *x == l);
    issues.sort_by(|a, b| (rank(a.level), &a.title).cmp(&(rank(b.level), &b.title)));
    let penalty: usize = issues
        .iter()
        .map(|i| match i.level {
            "critical" => 10,
            "warning" => 4,
            _ => 1,
        })
        .sum();
    let score = 100 - (penalty * 10 / entries.len().clamp(10, 1000)).min(100) as u32;
    Report { score, issues }
}

/// Проверка по Have I Been Pwned методом k-anonymity: наружу уходят только 5 символов хеша.
pub async fn breached(passwords: Vec<(Uuid, [u8; 20])>) -> Result<Vec<Uuid>> {
    let client = reqwest::Client::builder()
        .user_agent("password-range-check")
        .https_only(true)
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(ApiError::internal)?;
    let mut groups: HashMap<String, Vec<(Uuid, String)>> = HashMap::new();
    for (id, hash) in passwords {
        let hex: String = hash.iter().map(|b| format!("{b:02X}")).collect();
        groups.entry(hex[..5].to_owned()).or_default().push((id, hex[5..].to_owned()));
    }
    let mut found = vec![];
    for (prefix, items) in groups {
        let net = |_| ApiError::new("io", "не удалось обратиться к сервису проверки утечек");
        let r = client
            .get(format!("https://api.pwnedpasswords.com/range/{prefix}"))
            .header("Add-Padding", "true")
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(net)?;
        let body = r.text().await.map_err(net)?;
        found.extend(items.into_iter().filter(|(_, s)| listed(&body, s)).map(|(id, _)| id));
    }
    Ok(found)
}

/// Строки с нулём добавлены сервисом для маскировки размера ответа.
fn listed(body: &str, suffix: &str) -> bool {
    body.lines().filter_map(|l| l.trim().split_once(':')).any(|(s, n)| s == suffix && n != "0")
}

pub fn sha1(password: &str) -> [u8; 20] {
    Sha1::digest(password.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    #[test]
    fn range_answer() {
        assert!(super::listed("AA:3\r\nBB:0", "AA") && !super::listed("AA:3\r\nBB:0", "BB"));
        assert!(super::strength("123456").0 == 0 && super::strength("c7!kQz9#Lm2@vX").0 == 4);
    }
}
