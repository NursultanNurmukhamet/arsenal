use std::collections::{BTreeMap, HashMap, HashSet};

use arsenal_core::{
    model::{EntryView, Kind, S_PRIVATE_KEY},
    vault::Vault,
};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    ansible, arsenal_json, bitwarden,
    common::{NOTES, PASSWORD},
    crypto::b64,
    dotenv,
    error::{Error, Result},
    generic::OWN_COLUMNS,
    keepass,
    keys::parse_key,
    ppk, ssh_config,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    Kdbx,
    ArsenalJson,
    Csv,
    BitwardenJson,
    SshConfig,
    Ansible,
    Dotenv,
    Ppk,
}

impl Format {
    pub const ALL: [Format; 8] = [
        Format::Kdbx,
        Format::ArsenalJson,
        Format::Csv,
        Format::BitwardenJson,
        Format::SshConfig,
        Format::Ansible,
        Format::Dotenv,
        Format::Ppk,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Format::Kdbx => "kdbx",
            Format::ArsenalJson => "arsenal_json",
            Format::Csv => "csv",
            Format::BitwardenJson => "bitwarden_json",
            Format::SshConfig => "ssh_config",
            Format::Ansible => "ansible",
            Format::Dotenv => "dotenv",
            Format::Ppk => "ppk",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }

    /// Файл защищён паролем; остальные форматы требуют подтверждения риска.
    pub fn encrypted(self) -> bool {
        matches!(self, Format::Kdbx | Format::ArsenalJson)
    }

    /// В открытый файл попадают секреты. Файл `ppk` открыт, только если экспортировать его без пароля.
    pub fn exposes_secrets(self) -> bool {
        matches!(self, Format::Csv | Format::BitwardenJson | Format::Dotenv | Format::Ppk)
    }
}

/// Экспортирует записи `ids`. `password` нужен форматам, у которых [`Format::encrypted`] истинно;
/// для `ppk` он необязателен и задаёт парольную фразу файла.
pub fn export(format: Format, vault: &Vault, ids: &[Uuid], password: Option<&str>) -> Result<Zeroizing<Vec<u8>>> {
    let file_password = password.filter(|p| !p.is_empty());
    let wanted: HashSet<Uuid> = ids.iter().copied().collect();
    let all = vault.entries();
    let views: Vec<EntryView> = all.iter().filter(|e| wanted.contains(&e.id)).cloned().collect();
    if views.len() != wanted.len() {
        return Err(Error::Core(arsenal_core::error::Error::NotFound));
    }
    if views.is_empty() {
        return Err(Error::Invalid("не выбрано ни одной записи".into()));
    }
    let password = || file_password.ok_or_else(|| Error::Invalid("нужен пароль для файла".into()));
    match format {
        Format::Kdbx => keepass::export(vault, &wanted, password()?),
        Format::ArsenalJson => arsenal_json::seal(payload(vault, &views)?, password()?),
        Format::Csv => csv(vault, &views),
        Format::BitwardenJson => bitwarden::export(vault, &views, &group_paths(vault)),
        Format::SshConfig => ssh_config::export(&views, &all),
        Format::Ansible => ansible::export(&views, &all),
        Format::Dotenv => dotenv::export(vault, &views),
        Format::Ppk => ppk_file(vault, &views, file_password),
    }
}

/// Один ключ в формате PuTTY. Пароль файла становится парольной фразой, без него ключ записывается открыто.
fn ppk_file(vault: &Vault, views: &[EntryView], password: Option<&str>) -> Result<Zeroizing<Vec<u8>>> {
    let mut keys = views.iter().filter(|e| e.kind == Kind::SshKey);
    let key = match (keys.next(), keys.next()) {
        (Some(k), None) => k,
        (None, _) => return Err(Error::Invalid("среди выбранных записей нет SSH-ключа".into())),
        _ => return Err(Error::Invalid("в файл .ppk помещается один ключ, выберите одну запись".into())),
    };
    let secret = |n: &str| key.secrets.iter().any(|s| s == n).then(|| vault.secret(key.id, n)).transpose();
    let text = secret(S_PRIVATE_KEY)?.ok_or_else(|| Error::Invalid("в записи нет приватного ключа".into()))?;
    let phrase = secret(PASSWORD)?;
    let mut key_data = parse_key(&text, phrase.as_ref().map(|p| p.as_str())).map_err(|e| match e {
        // Иначе ошибку приняли бы за вопрос о пароле файла.
        Error::PasswordRequired | Error::WrongPassword => {
            Error::Invalid("парольная фраза ключа не сохранена в записи или не подходит".into())
        }
        e => e,
    })?;
    if key_data.comment().is_empty() {
        key_data.set_comment(key.title.as_str());
    }
    ppk::write(&key_data, password)
}

/// Пути групп ниже корня.
fn group_paths(vault: &Vault) -> HashMap<Uuid, Vec<String>> {
    let db = vault.database();
    db.iter_all_groups().map(|g| (g.id().uuid(), keepass::group_path(db, g.id()))).collect()
}

fn payload(vault: &Vault, views: &[EntryView]) -> Result<Vec<arsenal_json::Entry>> {
    let groups = group_paths(vault);
    views
        .iter()
        .map(|e| {
            let mut secrets = BTreeMap::new();
            for n in &e.secrets {
                secrets.insert(n.clone(), vault.secret(e.id, n)?.to_string());
            }
            let db_entry = vault.database().entry(e.id.into());
            let attachments = db_entry.iter().flat_map(|x| x.attachments_named());
            Ok(arsenal_json::Entry {
                id: e.id.to_string(),
                kind: e.kind,
                title: e.title.clone(),
                username: e.username.clone(),
                url: e.url.clone(),
                notes: e.notes.clone(),
                tags: e.tags.clone(),
                group: groups.get(&e.group).cloned().unwrap_or_default(),
                favorite: e.favorite,
                color: e.color.clone(),
                expires: e.expires,
                attrs: e.attrs.clone(),
                secrets,
                attachments: attachments.map(|(n, a)| (n.to_owned(), b64(a.data.get()))).collect(),
            })
        })
        .collect()
}

/// CSV со всеми полями. Вложения и история не экспортируются.
///
/// Табличный редактор выполнил бы ячейку, начинающуюся с `=`, `+`, `-`, `@`, табуляции или возврата каретки,
/// как формулу. Такие ячейки получают апостроф в начале, а имена изменённых столбцов записываются
/// в столбец `escaped` той же строки: значение меняется заметно, и импорт Arsenal возвращает его точно.
fn csv(vault: &Vault, views: &[EntryView]) -> Result<Zeroizing<Vec<u8>>> {
    let fail = |_| Error::Invalid("не удалось записать CSV".into());
    let groups = group_paths(vault);
    let mut w = csv::WriterBuilder::new().quote_style(csv::QuoteStyle::Always).from_writer(Vec::new());
    w.write_record(OWN_COLUMNS).map_err(fail)?;
    for e in views {
        let mut secrets: BTreeMap<String, String> = BTreeMap::new();
        for n in &e.secrets {
            secrets.insert(n.clone(), vault.secret(e.id, n)?.to_string());
        }
        let password = Zeroizing::new(secrets.remove(PASSWORD).unwrap_or_default());
        let notes = if e.kind == Kind::Note { secrets.remove(NOTES).unwrap_or_default() } else { e.notes.clone() };
        let notes = Zeroizing::new(notes);
        let mut attrs = e.attrs.clone();
        let mut take = |n: &str| attrs.remove(n).unwrap_or_default();
        let (host, port) = (take("host"), take("port"));
        let map = |m: &BTreeMap<String, String>| {
            if m.is_empty() { Ok(String::new()) } else { serde_json::to_string(m) }
        };
        let json = |_| Error::Invalid("не удалось записать CSV".into());
        let secrets_json = Zeroizing::new(map(&secrets).map_err(json)?);
        secrets.values_mut().for_each(Zeroize::zeroize);
        let id = e.id.to_string();
        let group = groups.get(&e.group).map(|p| p.join("/")).unwrap_or_default();
        let tags = e.tags.join(",");
        let expires = e.expires.map(|d| d.to_rfc3339()).unwrap_or_default();
        let attrs = map(&attrs).map_err(json)?;
        let cells: [&str; 16] = [
            &id,
            e.kind.as_str(),
            &group,
            &e.title,
            &e.username,
            &password,
            &e.url,
            &notes,
            &tags,
            &host,
            &port,
            &expires,
            if e.favorite { "1" } else { "" },
            e.color.as_deref().unwrap_or(""),
            &attrs,
            &secrets_json,
        ];
        let formula = |c: &str| c.starts_with(['=', '+', '-', '@', '\t', '\r']);
        let escaped: Vec<&str> = OWN_COLUMNS.iter().zip(cells).filter(|(_, c)| formula(c)).map(|(n, _)| *n).collect();
        let mut row: Vec<Zeroizing<String>> =
            cells.iter().map(|c| Zeroizing::new(if formula(c) { format!("'{c}") } else { (*c).to_owned() })).collect();
        row.push(Zeroizing::new(escaped.join(" ")));
        w.write_record(row.iter().map(|c| c.as_bytes())).map_err(fail)?;
    }
    w.into_inner().map(Zeroizing::new).map_err(|_| Error::Invalid("не удалось записать CSV".into()))
}
