//! Совместимость с KeePassXC. Нужен keepassxc-cli; в CI переменная ARSENAL_REQUIRE_KEEPASSXC
//! превращает его отсутствие в ошибку, чтобы тест не пропускался незаметно.

use std::{
    collections::BTreeMap,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

use arsenal_core::{
    keepass::db::{CustomDataItem, CustomDataValue, EntryId, Value},
    model::{EntryPatch, Kind},
    sshkey::{self, KeyAlgorithm},
    vault::{Cipher, Vault, VaultOptions},
};
use zeroize::Zeroizing;

const PW: &str = "Пароль-🔑";

fn available() -> bool {
    let ok = Command::new("keepassxc-cli").arg("--version").output().is_ok_and(|o| o.status.success());
    assert!(ok || std::env::var_os("ARSENAL_REQUIRE_KEEPASSXC").is_none(), "нужен keepassxc-cli");
    ok
}

fn cli(args: &[&str], path: &Path, rest: &[&str], input: &str) -> String {
    let mut c = Command::new("keepassxc-cli")
        .args(args)
        .arg(path)
        .args(rest)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let o = c.wait_with_output().unwrap();
    assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn arsenal_to_keepassxc_and_back() {
    if !available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for cipher in [Cipher::Aes256, Cipher::ChaCha20] {
        let path = dir.path().join(format!("база {cipher:?}.kdbx"));
        let mut v = Vault::create(&path, PW, None, &VaultOptions { cipher, ..Default::default() }).unwrap();
        let group = v.add_group(None, "Прод").unwrap();
        let sub = v.add_group(Some(group), "eu <&> west").unwrap();
        let private = sshkey::to_openssh(&sshkey::generate(KeyAlgorithm::Ed25519, "x").unwrap(), None).unwrap();
        let id = v
            .add_entry(
                Kind::Server,
                Some(sub),
                &EntryPatch {
                    title: Some("web-1".into()),
                    username: Some("root".into()),
                    url: Some("ssh://10.0.0.1".into()),
                    notes: Some("строка 1\nстрока 2 <b> & \"кавычки\"\tтаб".into()),
                    tags: Some(vec!["prod".into(), "eu".into()]),
                    attrs: BTreeMap::from([("host".into(), "10.0.0.1".into())]),
                    secrets: BTreeMap::from([
                        ("Password".into(), Zeroizing::new("v1".into())),
                        ("private_key".into(), private.clone()),
                    ]),
                    ..Default::default()
                },
            )
            .unwrap();
        v.update_entry(
            id,
            &EntryPatch {
                secrets: BTreeMap::from([("Password".into(), Zeroizing::new("п@роль  с пробелами ".into()))]),
                ..Default::default()
            },
        )
        .unwrap();
        let binary: Vec<u8> = (0..=255).cycle().take(70_000).collect();
        v.database_mut().entry_mut(EntryId::from(id)).unwrap().edit(|e| {
            e.add_attachment("файл.bin", Value::protected(binary.clone()));
            e.custom_data.insert(
                "plugin".into(),
                CustomDataItem { value: Some(CustomDataValue::String("значение".into())), last_modification_time: None },
            );
        });
        v.save().unwrap();
        let before = v.entry(id).unwrap();
        drop(v);

        let pw = format!("{PW}\n");
        let shown = cli(
            &["show", "-q", "-s", "-a", "Password", "-a", "arsenal.host", "-a", "private_key"],
            &path,
            &["Прод/eu <&> west/web-1"],
            &pw,
        );
        assert!(shown.starts_with("п@роль  с пробелами \n10.0.0.1\n"), "{shown:?}");
        assert!(shown.contains(private.trim()));
        let out = dir.path().join("out.bin");
        cli(&["attachment-export", "-q"], &path, &["Прод/eu <&> west/web-1", "файл.bin", out.to_str().unwrap()], &pw);
        assert_eq!(std::fs::read(&out).unwrap(), binary);

        // KeePassXC перезаписывает весь файл; ничего не должно пропасть.
        cli(&["add", "-q", "-p", "-u", "bob"], &path, &["добавлено в xc"], &format!("{PW}\nsecret2\n"));
        let mut v = Vault::open(&path, PW, None, 10).unwrap();
        let after = v.entry(id).unwrap();
        assert_eq!(serde_json::to_value(&before).unwrap(), serde_json::to_value(&after).unwrap());
        assert_eq!(v.secret(id, "Password").unwrap().as_str(), "п@роль  с пробелами ");
        assert_eq!(v.secret(id, "private_key").unwrap(), private);
        {
            let e = v.database().entry(EntryId::from(id)).unwrap();
            assert_eq!(e.history.as_ref().unwrap().get_entries()[0].get("Password"), Some("v1"));
            assert_eq!(e.attachment_by_name("файл.bin").unwrap().data.get(), &binary);
            assert_eq!(e.custom_data["plugin"].value, Some(CustomDataValue::String("значение".into())));
        }
        let added = v.entries().into_iter().find(|e| e.title == "добавлено в xc").unwrap();
        assert_eq!((added.kind, added.username.as_str()), (Kind::Password, "bob"));
        assert_eq!(v.secret(added.id, "Password").unwrap().as_str(), "secret2");

        // Корзина Arsenal понятна KeePassXC, и файл снова открывается после записи.
        v.trash_entry(added.id).unwrap();
        v.save().unwrap();
        drop(v);
        assert!(cli(&["ls", "-q", "-R"], &path, &[], &pw).contains("Корзина/"));
    }
}

#[test]
fn keepassxc_database_with_keyfile_opens() {
    if !available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (path, key) = (dir.path().join("xc.kdbx"), dir.path().join("k.keyx"));
    cli(&["db-create", "-q", "-p", "--set-key-file", key.to_str().unwrap()], &path, &[], &format!("{PW}\n{PW}\n"));
    let keyfile = std::fs::read(&key).unwrap();
    let mut v = Vault::open(&path, PW, Some(&keyfile), 10).unwrap();
    v.add_entry(Kind::Password, None, &EntryPatch { title: Some("из arsenal".into()), ..Default::default() }).unwrap();
    v.save().unwrap();
    drop(v);
    let list = cli(&["ls", "-q", "-k", key.to_str().unwrap()], &path, &[], &format!("{PW}\n"));
    assert!(list.contains("из arsenal"));
}

/// Ключевой файл Arsenal открывает базу в KeePassXC, а код 2FA совпадает с кодом KeePassXC.
#[test]
fn keyfile_and_totp_match_keepassxc() {
    if !available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("arsenal.keyx");
    std::fs::write(&key, arsenal_core::vault::generate_keyfile()).unwrap();
    let bytes = std::fs::read(&key).unwrap();
    assert!(String::from_utf8_lossy(&bytes).contains("<Version>2.0</Version>"));

    let path = dir.path().join("2fa.kdbx");
    let mut v = Vault::create(&path, PW, Some(&bytes), &VaultOptions::default()).unwrap();
    let otp = "otpauth://totp/GitHub:me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub";
    v.add_entry(
        Kind::Password,
        None,
        &EntryPatch {
            title: Some("github".into()),
            secrets: BTreeMap::from([("otp".to_string(), Zeroizing::new(otp.to_string()))]),
            ..Default::default()
        },
    )
    .unwrap();
    v.save().unwrap();
    drop(v);

    // Без ключевого файла база не открывается ни у нас, ни в KeePassXC.
    assert!(Vault::open(&path, PW, None, 0).is_err());
    let theirs = cli(&["show", "-q", "-t", "-k", key.to_str().unwrap()], &path, &["github"], &format!("{PW}\n"));
    let ours = arsenal_core::totp::Totp::parse(otp).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let around: Vec<String> = [now - 30, now, now + 30].iter().map(|t| ours.code_at(*t).code).collect();
    assert!(around.contains(&theirs.trim().to_string()), "KeePassXC: {theirs}, Arsenal: {around:?}");
    assert!(Vault::open(&path, PW, Some(&bytes), 0).is_ok());
}

/// Сильные параметры Argon2id база держит, а замер показывает реальное время.
#[test]
fn stronger_kdf_is_measured() {
    use arsenal_core::vault::{KdfParams, benchmark_kdf};
    let light = benchmark_kdf(KdfParams { memory_mib: 64, iterations: 3, parallelism: 4 }).unwrap();
    let heavy = benchmark_kdf(KdfParams { memory_mib: 256, iterations: 4, parallelism: 4 }).unwrap();
    assert!(heavy > light, "{heavy:?} > {light:?}");
    assert!(benchmark_kdf(KdfParams { memory_mib: 16, iterations: 1, parallelism: 1 }).is_err());
}
