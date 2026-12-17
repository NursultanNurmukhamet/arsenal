#![allow(dead_code)]

use std::collections::BTreeMap;

use arsenal_core::{
    model::{EntryPatch, Kind},
    sshkey::{self, KeyAlgorithm},
    vault::{Vault, VaultOptions},
};
use arsenal_io::{ImportItem, Input, Parsed, Source};
use tempfile::TempDir;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const PASSWORD: &str = "file password";

pub fn input<'a>(bytes: &'a [u8], name: &'a str) -> Input<'a> {
    Input { bytes, file_name: name, password: None, mapping: None }
}

pub fn run(source: Source, text: &str) -> Parsed {
    arsenal_io::parse(source, &input(text.as_bytes(), "file")).unwrap_or_else(|e| panic!("{}: {e}", source.as_str()))
}

pub fn secret<'a>(i: &'a ImportItem, name: &str) -> &'a str {
    i.patch.secrets.get(name).map_or("", |s| s.as_str())
}

pub fn attr<'a>(i: &'a ImportItem, name: &str) -> &'a str {
    i.patch.attrs.get(name).map_or("", String::as_str)
}

pub fn title(i: &ImportItem) -> &str {
    i.patch.title.as_deref().unwrap_or("")
}

pub fn by_title<'a>(p: &'a Parsed, t: &str) -> &'a ImportItem {
    p.items
        .iter()
        .find(|i| title(i) == t)
        .unwrap_or_else(|| panic!("нет записи {t}, есть: {:?}", p.items.iter().map(title).collect::<Vec<_>>()))
}

pub struct Sample {
    pub dir: TempDir,
    pub vault: Vault,
    pub key: Uuid,
    pub bastion: Uuid,
    pub web: Uuid,
    pub mail: Uuid,
    pub env: Uuid,
    pub note: Uuid,
    pub token: Uuid,
}

impl Sample {
    pub fn all(&self) -> Vec<Uuid> {
        vec![self.key, self.bastion, self.web, self.mail, self.env, self.note, self.token]
    }
}

pub fn empty_vault(dir: &TempDir, name: &str) -> Vault {
    Vault::create(&dir.path().join(name), "master", None, &VaultOptions::default()).unwrap()
}

pub fn patch(title: &str, user: &str, attrs: &[(&str, &str)], secrets: &[(&str, &str)]) -> EntryPatch {
    EntryPatch {
        title: Some(title.into()),
        username: (!user.is_empty()).then(|| user.into()),
        attrs: attrs.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect(),
        secrets: secrets.iter().map(|(k, v)| ((*k).into(), Zeroizing::new((*v).into()))).collect(),
        ..EntryPatch::default()
    }
}

/// Хранилище со всеми видами записей и неудобными значениями.
pub fn sample() -> Sample {
    let dir = tempfile::tempdir().unwrap();
    let mut v = empty_vault(&dir, "v.kdbx");
    let private = sshkey::generate(KeyAlgorithm::Ed25519, "demo@example").unwrap();
    let info = sshkey::info(&private).unwrap();
    let text = sshkey::to_openssh(&private, None).unwrap();
    let work = v.add_group(None, "Работа").unwrap();
    let sub = v.add_group(Some(work), "Прод").unwrap();
    let key = v
        .add_entry(
            Kind::SshKey,
            Some(work),
            &patch(
                "deploy key",
                "",
                &[("algorithm", &info.algorithm), ("fingerprint", &info.fingerprint), ("public_key", &info.public_key)],
                &[("private_key", &text)],
            ),
        )
        .unwrap();
    let bastion = v
        .add_entry(Kind::Server, None, &patch("bastion", "jump", &[("host", "bastion.example.com"), ("port", "2222")], &[]))
        .unwrap();
    let (k, j) = (key.to_string(), bastion.to_string());
    let mut p = patch(
        "web 01 / прод",
        "deploy",
        &[("host", "10.0.0.5"), ("env", "prod"), ("ansible_groups", "web,db"), ("key", &k), ("jump", &j), ("ai", "auto")],
        &[("Password", "=cmd|'/c calc'!A1"), ("sudo", "п\"а,р;о\nль")],
    );
    p.tags = Some(vec!["nginx".into(), "eu".into()]);
    p.favorite = Some(true);
    p.color = Some("#ff0000".into());
    p.notes = Some("-начинается с минуса\nвторая строка".into());
    let web = v.add_entry(Kind::Server, Some(sub), &p).unwrap();
    let mut p = patch("mail", "ivan@example.com", &[("pin hint", "год")], &[("Password", "p@ss' \"$x`"), ("otp", "JBSWY3DP")]);
    p.url = Some("https://mail.example.com/login?x=1&y=2".into());
    p.expires = Some(Some("2031-02-03T04:05:06Z".parse().unwrap()));
    let mail = v.add_entry(Kind::Password, Some(work), &p).unwrap();
    v.database_mut()
        .entry_mut(mail.into())
        .unwrap()
        .add_attachment("scan.bin", arsenal_core::keepass::db::Value::protected(vec![0u8, 255, 7]));
    let env = v
        .add_entry(
            Kind::Env,
            None,
            &patch(
                "app env",
                "",
                &[],
                &[
                    ("env.DATABASE_URL", "postgres://u:p@h/db?x=1#frag"),
                    ("env.MULTI", "line1\nline2 \\n $HOME"),
                    ("env.QUOTED", "it's \"fine\" `x` \\ $y"),
                    ("env.SPACE", " lead and trail "),
                ],
            ),
        )
        .unwrap();
    let note = v.add_entry(Kind::Note, None, &patch("заметка", "", &[], &[("Notes", "секретный текст\n# и ещё")])).unwrap();
    let token = v.add_entry(Kind::Token, None, &patch("api", "", &[("service", "github")], &[("value", "ghp_fake000")])).unwrap();
    Sample { dir, vault: v, key, bastion, web, mail, env, note, token }
}

/// Сравнимое представление записи.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Default)]
pub struct Dump {
    pub title: String,
    pub kind: String,
    pub username: String,
    pub url: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub color: Option<String>,
    pub expires: Option<String>,
    pub group: Vec<String>,
    pub attrs: BTreeMap<String, String>,
    pub secrets: BTreeMap<String, String>,
    pub attachments: BTreeMap<String, Vec<u8>>,
    pub key: Option<String>,
    pub jump: Option<String>,
}

pub fn dump_vault(v: &Vault, ids: &[Uuid]) -> Vec<Dump> {
    let groups = v.groups();
    let name = |id: Option<&String>| id.and_then(|s| s.parse().ok()).and_then(|i| v.entry(i).ok()).map(|e| e.title);
    let mut out: Vec<Dump> = ids
        .iter()
        .map(|id| {
            let e = v.entry(*id).unwrap();
            let mut group = vec![];
            let mut at = groups.iter().find(|g| g.id == e.group);
            while let Some(g) = at.filter(|g| g.parent.is_some()) {
                group.insert(0, g.name.clone());
                at = groups.iter().find(|p| Some(p.id) == g.parent);
            }
            let mut attrs = e.attrs.clone();
            let (key, jump) = (name(attrs.remove("key").as_ref()), name(attrs.remove("jump").as_ref()));
            attrs.remove("ai");
            let db = v.database().entry((*id).into()).unwrap();
            Dump {
                title: e.title,
                kind: e.kind.as_str().into(),
                username: e.username,
                url: e.url,
                notes: e.notes,
                tags: e.tags,
                favorite: e.favorite,
                color: e.color,
                expires: e.expires.map(|d| d.to_rfc3339()),
                group,
                attrs,
                secrets: e.secrets.iter().map(|n| (n.clone(), v.secret(*id, n).unwrap().to_string())).collect(),
                attachments: db.attachments_named().map(|(n, a)| (n.to_owned(), a.data.get().clone())).collect(),
                key,
                jump,
            }
        })
        .collect();
    out.sort();
    out
}

pub fn dump_items(p: &Parsed) -> Vec<Dump> {
    let mut out: Vec<Dump> = p
        .items
        .iter()
        .map(|i| {
            assert_eq!(i.error, None, "{}", title(i));
            Dump {
                title: title(i).into(),
                kind: i.kind.as_str().into(),
                username: i.patch.username.clone().unwrap_or_default(),
                url: i.patch.url.clone().unwrap_or_default(),
                notes: i.patch.notes.clone().unwrap_or_default(),
                tags: i.patch.tags.clone().unwrap_or_default(),
                favorite: i.patch.favorite.unwrap_or(false),
                color: i.patch.color.clone(),
                expires: i.patch.expires.flatten().map(|d| d.to_rfc3339()),
                group: i.group.clone(),
                attrs: i.patch.attrs.clone(),
                secrets: i.patch.secrets.iter().map(|(k, v)| (k.clone(), v.to_string())).collect(),
                attachments: i.attachments.iter().map(|(n, d)| (n.clone(), d.to_vec())).collect(),
                key: i.key_ref.map(|k| title(&p.items[k]).to_owned()),
                jump: i.jump_ref.map(|k| title(&p.items[k]).to_owned()),
            }
        })
        .collect();
    out.sort();
    out
}

/// Каждый элемент без ошибки обязан приниматься хранилищем.
pub fn assert_accepted(p: &Parsed) {
    let dir = tempfile::tempdir().unwrap();
    let mut v = empty_vault(&dir, "accept.kdbx");
    for i in p.items.iter().filter(|i| i.error.is_none()) {
        v.add_entry(i.kind, None, &i.patch).unwrap_or_else(|e| panic!("{}: {e}", title(i)));
    }
}
