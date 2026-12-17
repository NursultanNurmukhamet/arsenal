use std::{collections::BTreeMap, fs};

use arsenal_core::{
    Error,
    keepass::{
        Database, DatabaseKey,
        config::{KdfConfig, OuterCipherConfig},
    },
    model::{EntryPatch, Kind},
    vault::{Cipher, KdfParams, Vault, VaultOptions},
};
use chrono::{Duration, Utc};
use zeroize::Zeroizing;

const PW: &str = "пароль с юникодом 1";

fn patch(title: &str) -> EntryPatch {
    EntryPatch { title: Some(title.into()), ..Default::default() }
}

fn secrets(name: &str, value: &str) -> BTreeMap<String, Zeroizing<String>> {
    BTreeMap::from([(name.to_owned(), Zeroizing::new(value.to_owned()))])
}

#[test]
fn roundtrip_and_kdf_defaults() {
    let dir = tempfile::tempdir().unwrap();
    // Путь с пробелом и кириллицей (5.9).
    let path = dir.path().join("мой сейф.kdbx");
    for cipher in [Cipher::Aes256, Cipher::ChaCha20] {
        let _ = fs::remove_file(&path);
        let mut v = Vault::create(&path, PW, None, &VaultOptions { cipher, ..Default::default() }).unwrap();
        let mut p = patch("web-1");
        p.username = Some("root".into());
        p.attrs = BTreeMap::from([("host".into(), "10.0.0.1".into()), ("env".into(), "prod".into())]);
        p.secrets = secrets("Password", "тайна");
        let id = v.add_entry(Kind::Server, None, &p).unwrap();
        v.save().unwrap();
        drop(v);

        let v = Vault::open(&path, PW, None, 10).unwrap();
        let e = v.entry(id).unwrap();
        assert_eq!((e.kind, e.title.as_str(), e.attrs["host"].as_str()), (Kind::Server, "web-1", "10.0.0.1"));
        assert_eq!(e.secrets, ["Password"]);
        assert_eq!(v.secret(id, "Password").unwrap().as_str(), "тайна");
        assert!(!serde_json::to_string(&v.entries()).unwrap().contains("тайна"));
        let cfg = &v.database().config;
        assert!(matches!(cfg.kdf_config, KdfConfig::Argon2id { iterations: 3, memory: 67_108_864, .. }));
        assert_eq!(cfg.outer_cipher_config == OuterCipherConfig::ChaCha20, cipher == Cipher::ChaCha20);
    }
}

#[test]
fn wrong_password_and_weak_kdf() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.kdbx");
    let weak = VaultOptions { kdf: KdfParams { memory_mib: 1, iterations: 1, parallelism: 1 }, ..Default::default() };
    assert!(matches!(Vault::create(&path, PW, None, &weak), Err(Error::Invalid(_))));
    assert!(matches!(Vault::create(&path, "", None, &Default::default()), Err(Error::EmptyPassword)));
    assert!(!path.exists());
    drop(Vault::create(&path, PW, Some(b"key file"), &Default::default()).unwrap());
    assert!(matches!(Vault::open(&path, "нет", Some(b"key file"), 10), Err(Error::WrongKey)));
    assert!(matches!(Vault::open(&path, PW, None, 10), Err(Error::WrongKey)));
    Vault::open(&path, PW, Some(b"key file"), 10).unwrap();
}

#[test]
fn second_instance_and_external_change_are_detected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.kdbx");
    let mut v = Vault::create(&path, PW, None, &Default::default()).unwrap();
    assert!(matches!(Vault::open(&path, PW, None, 10), Err(Error::Locked)));
    assert!(matches!(Vault::create(&path, PW, None, &Default::default()), Err(Error::Locked)));

    // Другая программа переписала файл: чужие изменения нельзя затирать.
    let mut other = Database::parse(&fs::read(&path).unwrap(), DatabaseKey::new().with_password(PW)).unwrap();
    other.root_mut().add_entry();
    let mut bytes = vec![];
    other.save(&mut bytes, DatabaseKey::new().with_password(PW)).unwrap();
    fs::write(&path, &bytes).unwrap();
    assert!(matches!(v.save(), Err(Error::ChangedOnDisk)));
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

#[test]
fn backups_are_rotated_and_openable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.kdbx");
    let mut v = Vault::create(&path, PW, None, &VaultOptions { backups: 3, ..Default::default() }).unwrap();
    for i in 0..5 {
        v.add_entry(Kind::Password, None, &patch(&i.to_string())).unwrap();
        v.save().unwrap();
    }
    let backups = v.list_backups().unwrap();
    assert_eq!(backups.len(), 3);
    let newest = Database::parse(&fs::read(&backups[0]).unwrap(), DatabaseKey::new().with_password(PW)).unwrap();
    assert_eq!(newest.num_entries(), 4);
}

#[test]
fn change_password() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.kdbx");
    let mut v = Vault::create(&path, PW, None, &Default::default()).unwrap();
    v.change_password("новый", None).unwrap();
    assert!(v.verify_password("новый", None) && !v.verify_password(PW, None));
    v.save().unwrap();
    drop(v);
    assert!(matches!(Vault::open(&path, PW, None, 10), Err(Error::WrongKey)));
    Vault::open(&path, "новый", None, 10).unwrap();
}

#[test]
fn history_rollback_and_trash() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(&dir.path().join("a.kdbx"), PW, None, &Default::default()).unwrap();
    let group = v.add_group(None, "Прод").unwrap();
    let mut p = patch("db");
    p.secrets = secrets("Password", "v1");
    let id = v.add_entry(Kind::Password, Some(group), &p).unwrap();
    v.update_entry(id, &EntryPatch { secrets: secrets("Password", "v2"), ..Default::default() }).unwrap();
    assert_eq!(v.entry(id).unwrap().history, 1);
    v.restore_version(id, 0).unwrap();
    assert_eq!(v.secret(id, "Password").unwrap().as_str(), "v1");
    assert_eq!(v.entry(id).unwrap().history, 2);

    assert!(v.delete_forever(id).is_err());
    v.trash_entry(id).unwrap();
    assert!(v.entry(id).unwrap().trashed);
    v.restore_entry(id).unwrap();
    let e = v.entry(id).unwrap();
    assert!(!e.trashed && e.group == group);

    v.trash_entry(id).unwrap();
    assert_eq!(v.purge_trash(Utc::now() + Duration::days(29)), 0);
    assert_eq!(v.purge_trash(Utc::now() + Duration::days(31)), 1);
    assert!(matches!(v.entry(id), Err(Error::NotFound)));
}

#[test]
fn rejects_ssh_option_injection() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(&dir.path().join("a.kdbx"), PW, None, &Default::default()).unwrap();
    for host in ["-oProxyCommand=calc", "a b", "a;b", "a&b", "a\nb", "$(x)"] {
        let mut p = patch("x");
        p.attrs.insert("host".into(), host.into());
        assert!(v.add_entry(Kind::Server, None, &p).is_err(), "{host}");
    }
    let mut p = patch("x");
    p.attrs.insert("port".into(), "70000".into());
    assert!(v.add_entry(Kind::Server, None, &p).is_err());
}
