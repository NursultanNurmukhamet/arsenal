//! Экспорт и обратный импорт.

mod common;

use arsenal_core::model::Kind;
use arsenal_io::{Error, Format, Input, Source, detect, export, parse, parse_key};
use common::*;

fn import(source: Source, bytes: &[u8], password: Option<&str>) -> arsenal_io::Parsed {
    parse(source, &Input { bytes, file_name: "export", password, mapping: None }).unwrap()
}

#[test]
fn full_fidelity_formats() {
    let s = sample();
    let want = dump_vault(&s.vault, &s.all());
    for (format, source, password) in
        [(Format::Kdbx, Source::Kdbx, Some(PASSWORD)), (Format::ArsenalJson, Source::Json, Some(PASSWORD))]
    {
        let out = export(format, &s.vault, &s.all(), password).unwrap();
        assert!(!contains(&out, b"ghp_fake000") && !contains(&out, "заметка".as_bytes()));
        assert_eq!(detect(&input(&out, "x")), Some(source));
        let p = import(Source::Auto, &out, password);
        assert!(!p.plaintext);
        assert_eq!(dump_items(&p), want, "{}", format.as_str());
        assert_accepted(&p);
        for wrong in [Some("wrong"), None, Some("")] {
            let r = parse(source, &Input { bytes: &out, file_name: "", password: wrong, mapping: None });
            match (wrong, r.err().unwrap()) {
                (Some("wrong"), Error::WrongPassword) | (_, Error::PasswordRequired) => {}
                (_, e) => panic!("{e}"),
            }
        }
        assert!(export(format, &s.vault, &s.all(), None).is_err(), "пароль обязателен");
    }
}

#[test]
fn plain_formats() {
    let s = sample();
    let mut want = dump_vault(&s.vault, &s.all());
    // Вложения эти форматы не хранят.
    want.iter_mut().for_each(|d| d.attachments.clear());
    for (format, source) in [(Format::Csv, Source::Csv), (Format::BitwardenJson, Source::BitwardenJson)] {
        let out = export(format, &s.vault, &s.all(), None).unwrap();
        assert_eq!(detect(&input(&out, "x.csv")), Some(source));
        let p = import(Source::Auto, &out, None);
        assert!(p.plaintext);
        assert_eq!(dump_items(&p), want, "{}", format.as_str());
    }
}

#[test]
fn csv_marks_formula_cells() {
    let s = sample();
    let out = export(Format::Csv, &s.vault, &[s.web], None).unwrap();
    let mut r = csv::Reader::from_reader(&out[..]);
    let head = r.headers().unwrap().clone();
    let row = r.records().next().unwrap().unwrap();
    for (name, cell) in head.iter().zip(&row) {
        assert!(!cell.starts_with(['=', '+', '-', '@', '\t', '\r']), "{name}");
    }
    let get = |n: &str| row.get(head.iter().position(|h| h == n).unwrap()).unwrap();
    assert_eq!(get("escaped"), "password notes");
    assert_eq!(get("password"), "'=cmd|'/c calc'!A1");
}

#[test]
fn kdbx_contains_only_selected() {
    let mut s = sample();
    // История и чужие группы не должны утечь в копию.
    let secret_group = s.vault.add_group(None, "Тайная группа").unwrap();
    s.vault.add_entry(Kind::Password, Some(secret_group), &patch("hidden", "", &[], &[("Password", "x")])).unwrap();
    s.vault.update_entry(s.mail, &patch("mail", "", &[], &[("Password", "second")])).unwrap();
    let out = export(Format::Kdbx, &s.vault, &[s.mail], Some(PASSWORD)).unwrap();
    let key = arsenal_core::keepass::DatabaseKey::new().with_password(PASSWORD);
    let db = arsenal_core::keepass::Database::parse(&out, key).unwrap();
    assert_eq!(db.num_entries(), 1);
    let mut groups: Vec<_> = db.iter_all_groups().map(|g| g.name.clone()).collect();
    groups.sort();
    assert_eq!(groups, ["v", "Работа"]);
    assert_eq!(db.deleted_objects.len(), 0);
    let e = db.entry(s.mail.into()).unwrap();
    assert_eq!(e.history.as_ref().unwrap().get_entries().len(), 1);
    assert_eq!(e.attachment_by_name("scan.bin").unwrap().data.get(), &vec![0u8, 255, 7]);
    assert_eq!(s.vault.entries().len(), 8, "исходное хранилище не изменилось");
}

#[test]
fn ssh_config_and_ansible() {
    let s = sample();
    let all = s.all();
    let out = export(Format::SshConfig, &s.vault, &all, None).unwrap();
    assert!(!contains(&out, b"calc"));
    let p = import(Source::SshDir, &out, None);
    assert_eq!(p.items.len(), 2);
    let web = by_title(&p, "web-01---prod");
    assert_eq!((attr(web, "host"), web.patch.username.as_deref()), ("10.0.0.5", Some("deploy")));
    let jump = &p.items[web.jump_ref.unwrap()];
    assert_eq!((attr(jump, "host"), attr(jump, "port")), ("bastion.example.com", "2222"));

    let out = export(Format::Ansible, &s.vault, &all, None).unwrap();
    assert!(!contains(&out, b"calc"));
    let p = parse(Source::Auto, &input(&out, "inventory.yml")).unwrap();
    assert_eq!(p.source, Source::Ansible);
    assert!(!p.plaintext);
    assert_eq!(p.items.len(), 2);
    let web = by_title(&p, "web-01---prod");
    assert_eq!(attr(web, "host"), "10.0.0.5");
    let mut groups: Vec<_> = attr(web, "ansible_groups").split(',').collect();
    groups.sort();
    assert_eq!(groups, ["db", "eu", "nginx", "prod", "web"]);
    assert_eq!(attr(&p.items[web.jump_ref.unwrap()], "port"), "2222");
}

#[test]
fn jump_outside_selection_uses_address() {
    let s = sample();
    let out = export(Format::SshConfig, &s.vault, &[s.web], None).unwrap();
    assert!(contains(&out, b"ProxyJump jump@bastion.example.com:2222"));
}

#[test]
fn unsafe_server_never_reaches_config() {
    // Другая программа могла записать в базу что угодно, минуя проверки Arsenal.
    let mut s = sample();
    {
        let mut e = s.vault.database_mut().entry_mut(s.bastion.into()).unwrap();
        e.set_unprotected("arsenal.host", "-oProxyCommand=calc");
        e.set_unprotected("Title", "x\n  ProxyCommand calc");
    }
    let ids = [s.bastion, s.web];
    for f in [Format::SshConfig, Format::Ansible] {
        let out = String::from_utf8(export(f, &s.vault, &ids, None).unwrap().to_vec()).unwrap();
        assert!(!out.contains("-oProxyCommand"), "{out}");
        assert!(out.lines().filter(|l| l.contains("calc")).all(|l| l.trim().starts_with('#')), "{out}");
        assert!(out.contains("Пропущено"));
    }
}

#[test]
fn dotenv() {
    let s = sample();
    let out = export(Format::Dotenv, &s.vault, &[s.env, s.mail], None).unwrap();
    let p = parse(Source::Dotenv, &input(&out, "/a/.env")).unwrap();
    assert_eq!(p.items.len(), 1);
    assert_eq!(title(&p.items[0]), ".env");
    let want = dump_vault(&s.vault, &[s.env]).remove(0).secrets;
    assert_eq!(dump_items(&p)[0].secrets, want);
    // Та же запись в настоящей оболочке.
    if cfg!(unix) {
        let file = s.dir.path().join("env");
        std::fs::write(&file, &out[..]).unwrap();
        for (name, value) in &want {
            let name = name.strip_prefix("env.").unwrap();
            let script = format!(". {} && printf %s \"${name}\"", file.display());
            let got = std::process::Command::new("sh").args(["-c", &script]).output().unwrap();
            assert_eq!(String::from_utf8(got.stdout).unwrap(), *value, "{name}");
        }
    }
}

#[test]
fn dotenv_conflict_is_an_error() {
    let mut s = sample();
    let other = s.vault.add_entry(Kind::Env, None, &patch("other", "", &[], &[("env.SPACE", "другое")])).unwrap();
    let e = export(Format::Dotenv, &s.vault, &[s.env, other], None).unwrap_err().to_string();
    assert!(e.contains("SPACE") && !e.contains("другое"), "{e}");
    assert!(export(Format::Dotenv, &s.vault, &[s.mail], None).is_err());
}

#[test]
fn errors() {
    let s = sample();
    assert!(export(Format::Csv, &s.vault, &[], None).is_err());
    assert!(export(Format::Csv, &s.vault, &[uuid::Uuid::new_v4()], None).is_err());
    assert!(export(Format::SshConfig, &s.vault, &[s.mail], None).is_err());
    for f in Format::ALL {
        assert_eq!(Format::parse(f.as_str()), Some(f));
    }
    for f in Source::ALL {
        assert_eq!(Source::parse(f.as_str()), Some(f));
    }
}

#[test]
fn arsenal_json_header_is_authenticated() {
    let s = sample();
    let out = export(Format::ArsenalJson, &s.vault, &[s.token], Some(PASSWORD)).unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(doc["arsenal_export"]["memory_kib"], 65536);
    assert_eq!(doc["arsenal_export"]["iterations"], 3);
    let open = |d: &serde_json::Value, password: &str| {
        let b = serde_json::to_vec(d).unwrap();
        parse(Source::Json, &Input { bytes: &b, file_name: "", password: Some(password), mapping: None }).err()
    };
    assert!(open(&doc, PASSWORD).is_none());
    let mut bad = doc.clone();
    bad["data"] = serde_json::json!(format!("A{}", &doc["data"].as_str().unwrap()[1..]));
    if bad != doc {
        assert!(matches!(open(&bad, PASSWORD), Some(Error::WrongPassword)));
    }
    // Нельзя незаметно изменить запись заголовка, даже не влияющую на ключ.
    let mut bad = doc.clone();
    let nonce = doc["arsenal_export"]["nonce"].as_str().unwrap();
    bad["arsenal_export"]["nonce"] = serde_json::json!(format!(" {nonce}"));
    assert!(matches!(open(&bad, PASSWORD), Some(Error::WrongPassword)));
    for (field, value) in [("memory_kib", 4_000_000_000u64), ("iterations", 4_000_000_000), ("parallelism", 100_000)] {
        let mut bad = doc.clone();
        bad["arsenal_export"][field] = value.into();
        assert!(matches!(open(&bad, PASSWORD), Some(Error::Unsupported(_))), "{field}");
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn ppk() {
    let mut s = sample();
    let fingerprint = s.vault.entry(s.key).unwrap().attrs["fingerprint"].clone();
    for password in [None, Some(""), Some(PASSWORD)] {
        // Посторонние записи в выборке не мешают.
        let out = export(Format::Ppk, &s.vault, &[s.key, s.mail], password).unwrap();
        let locked = password.is_some_and(|p| !p.is_empty());
        assert_eq!(contains(&out, b"Encryption: aes256-cbc\n"), locked);
        let text = std::str::from_utf8(&out).unwrap();
        if locked {
            assert!(matches!(parse_key(text, None), Err(Error::PasswordRequired)));
            assert!(matches!(parse_key(text, Some("нет")), Err(Error::WrongPassword)));
        }
        let key = parse_key(text, password).unwrap();
        assert_eq!(arsenal_core::sshkey::info(&key).unwrap().fingerprint, fingerprint);
        assert_eq!(key.comment().to_string(), "demo@example");
        let p = import(Source::Auto, &out, password);
        assert_eq!(attr(&p.items[0], "fingerprint"), fingerprint);
    }
    let again = |v| export(Format::Ppk, v, &[s.key], Some(PASSWORD)).unwrap();
    assert_ne!(again(&s.vault), again(&s.vault), "соль и дополнение случайны");
    assert!(matches!(export(Format::Ppk, &s.vault, &[s.mail], None), Err(Error::Invalid(_))));

    // Ключ, который хранится зашифрованным, открывается фразой из своей записи.
    let key = arsenal_core::sshkey::generate(arsenal_core::sshkey::KeyAlgorithm::Ed25519, "").unwrap();
    let text = arsenal_core::sshkey::to_openssh(&key, Some("своя")).unwrap();
    let mut add =
        |secrets: &[(&str, &str)]| s.vault.add_entry(Kind::SshKey, None, &patch("имя\nзаписи", "", &[], secrets)).unwrap();
    let known = add(&[("private_key", &text), ("Password", "своя")]);
    let unknown = add(&[("private_key", &text)]);
    let out = export(Format::Ppk, &s.vault, &[known], Some("другая")).unwrap();
    let out = std::str::from_utf8(&out).unwrap();
    assert_eq!(parse_key(out, Some("другая")).unwrap().key_data(), key.key_data());
    assert_eq!(out.lines().filter(|l| l.contains("записи")).count(), 1);
    assert!(out.contains("Comment: имя"));
    for ids in [vec![unknown], vec![s.key, known]] {
        assert!(matches!(export(Format::Ppk, &s.vault, &ids, None), Err(Error::Invalid(_))));
    }
}
