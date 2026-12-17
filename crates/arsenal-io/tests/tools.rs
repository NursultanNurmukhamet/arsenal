//! Сверка с настоящими программами. Тест пропускается, если программы нет в системе,
//! а при ARSENAL_REQUIRE_TOOLS=1 её отсутствие считается ошибкой.
#![cfg(unix)]

mod common;

use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

use base64::{Engine, engine::general_purpose::STANDARD};

use arsenal_core::{
    model::Kind,
    sshkey::{self, KeyAlgorithm},
};
use arsenal_io::{Error, Format, Input, Source, export, parse, parse_key};
use common::*;

fn have(tool: &str) -> bool {
    let found = Command::new("sh").args(["-c", &format!("command -v {tool}")]).output().unwrap().status.success();
    assert!(found || std::env::var_os("ARSENAL_REQUIRE_TOOLS").is_none(), "нет программы {tool}");
    if !found {
        eprintln!("пропущено: нет {tool}");
    }
    found
}

fn tool(cmd: &str, args: &[&str], stdin: &str) -> String {
    let mut c = Command::new(cmd).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let _ = c.stdin.take().unwrap().write_all(stdin.as_bytes());
    let out = c.wait_with_output().unwrap();
    assert!(out.status.success(), "{cmd} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

fn path(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// Значение параметра из вывода `ssh -G`.
fn ssh_g(file: &Path, host: &str, key: &str) -> String {
    let out = tool("ssh", &["-G", "-F", path(file), host], "");
    out.lines().find_map(|l| l.strip_prefix(&format!("{key} "))).unwrap_or("").to_owned()
}

#[test]
fn keepassxc_reads_our_kdbx() {
    if !have("keepassxc-cli") {
        return;
    }
    let s = sample();
    let file = s.dir.path().join("out.kdbx");
    std::fs::write(&file, export(Format::Kdbx, &s.vault, &s.all(), Some(PASSWORD)).unwrap()).unwrap();
    let pass = format!("{PASSWORD}\n");
    let list = tool("keepassxc-cli", &["ls", "-q", "-R", "-f", path(&file)], &pass);
    assert!(list.contains("Работа/mail") && list.contains("bastion"), "{list}");
    let show = |attr: &str| tool("keepassxc-cli", &["show", "-q", "-s", "-a", attr, path(&file), "Работа/mail"], &pass);
    assert_eq!(show("Password").trim_end_matches('\n'), "p@ss' \"$x`");
    assert_eq!(show("arsenal.pin hint").trim(), "год");
    let out = s.dir.path().join("att");
    tool("keepassxc-cli", &["attachment-export", "-q", path(&file), "Работа/mail", "scan.bin", path(&out)], &pass);
    assert_eq!(std::fs::read(&out).unwrap(), [0, 255, 7]);

    // Обратно: CSV, XML и базу, созданные KeePassXC, читаем мы.
    let csv = tool("keepassxc-cli", &["export", "-q", "-f", "csv", path(&file)], &pass);
    let p = parse(Source::Auto, &input(csv.as_bytes(), "x.csv")).unwrap();
    assert_eq!(p.source, Source::KeepassCsv);
    let mail = by_title(&p, "mail");
    assert_eq!((secret(mail, "Password"), mail.group.clone()), ("p@ss' \"$x`", vec!["Работа".to_owned()]));
    let xml = tool("keepassxc-cli", &["export", "-q", "-f", "xml", path(&file)], &pass);
    let p = parse(Source::Auto, &input(xml.as_bytes(), "x.xml")).unwrap();
    assert_eq!(p.source, Source::KeepassXml);
    let web = by_title(&p, "web 01 / прод");
    assert_eq!((web.kind, attr(web, "host"), secret(web, "Password")), (Kind::Server, "10.0.0.5", "=cmd|'/c calc'!A1"));
    assert_eq!(title(&p.items[web.key_ref.unwrap()]), "deploy key");
    // Содержимое вложений KDBX 4 в XML не попадает, об этом остаётся заметка.
    let mail = by_title(&p, "mail");
    assert_eq!((mail.error.as_deref(), mail.attachments.len()), (None, 0));
    assert!(mail.patch.notes.as_deref().unwrap().contains("scan.bin"));

    let made = s.dir.path().join("made.kdbx");
    tool("keepassxc-cli", &["db-create", "-q", "-p", path(&made)], &format!("{PASSWORD}\n{PASSWORD}\n"));
    tool("keepassxc-cli", &["mkdir", "-q", path(&made), "grp"], &pass);
    let add = ["add", "-q", "-u", "bob", "--url", "ssh://bob@h.example:2022", "-p", path(&made), "grp/entry"];
    tool("keepassxc-cli", &add, &format!("{PASSWORD}\nсекрет bob\n"));
    let import = ["attachment-import", "-q", path(&made), "grp/entry", "scan.bin", path(&out)];
    tool("keepassxc-cli", &import, &pass);
    // Эта база в формате KDBX 3.1, у неё вложения в XML есть.
    let xml = tool("keepassxc-cli", &["export", "-q", "-f", "xml", path(&made)], &pass);
    let p = parse(Source::Auto, &input(xml.as_bytes(), "x.xml")).unwrap();
    assert_eq!(&by_title(&p, "entry").attachments[0].1[..], [0, 255, 7]);
    let bytes = std::fs::read(&made).unwrap();
    let p = parse(Source::Auto, &Input { bytes: &bytes, file_name: "", password: Some(PASSWORD), mapping: None }).unwrap();
    let e = by_title(&p, "entry");
    assert_eq!((e.kind, attr(e, "port"), secret(e, "Password")), (Kind::Server, "2022", "секрет bob"));
    assert_eq!(e.group, ["grp"]);
}

#[test]
fn ssh_reads_our_config() {
    if !have("ssh") {
        return;
    }
    let mut s = sample();
    let mut add = |t: &str, u: &str, h: &str| s.vault.add_entry(Kind::Server, None, &patch(t, u, &[("host", h)], &[])).unwrap();
    let extra = [add("win", "DOMAIN\\user", "win.example"), add("v6", "root", "2001:db8::1")];
    let mut ids = s.all();
    ids.extend(extra);
    let file = s.dir.path().join("config");
    let text = export(Format::SshConfig, &s.vault, &ids, None).unwrap();
    std::fs::write(&file, &text).unwrap();
    for (host, key, want) in [
        ("web-01---prod", "hostname", "10.0.0.5"),
        ("web-01---prod", "user", "deploy"),
        ("web-01---prod", "port", "22"),
        ("web-01---prod", "proxyjump", "bastion"),
        ("bastion", "port", "2222"),
        ("win", "user", "DOMAIN\\user"),
        ("v6", "hostname", "2001:db8::1"),
    ] {
        assert_eq!(ssh_g(&file, host, key), want, "{host} {key}\n{}", String::from_utf8_lossy(&text));
    }
}

/// Наш разбор config даёт те же значения, что и `ssh -G`.
#[test]
fn our_config_parser_agrees_with_ssh() {
    if !have("ssh") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let text = "User global\nHost a b\n  HostName %h.example.com\n  Port 2201\nHost a* !ab\n  User wild\n  Port 1\n\
                Host=ab\n  User = quoted\n  Hostname \"ab.example\"\nHost c\n  User DOM\\\\x\n  HostName c.example\nHost *\n  User last\n  Port 2299\n";
    let file = dir.path().join("config");
    std::fs::write(&file, text).unwrap();
    let p = arsenal_io::parse_ssh_dir(dir.path(), None).unwrap();
    for host in ["a", "b", "ab", "c"] {
        let i = by_title(&p, host);
        assert_eq!(attr(i, "host"), ssh_g(&file, host, "hostname"), "{host}");
        assert_eq!(i.patch.username.as_deref().unwrap_or(""), ssh_g(&file, host, "user"), "{host}");
        assert_eq!(attr(i, "port"), ssh_g(&file, host, "port"), "{host}");
    }
}

fn inventory(file: &Path) -> serde_json::Value {
    let out = tool("ansible-inventory", &["-i", path(file), "--list"], "");
    serde_json::from_str(&out).unwrap()
}

#[test]
fn ansible_reads_our_inventory() {
    if !have("ansible-inventory") {
        return;
    }
    let s = sample();
    let file = s.dir.path().join("inv.yml");
    std::fs::write(&file, export(Format::Ansible, &s.vault, &s.all(), None).unwrap()).unwrap();
    let doc = inventory(&file);
    let web = &doc["_meta"]["hostvars"]["web-01---prod"];
    assert_eq!(web["ansible_host"], "10.0.0.5", "{doc}");
    assert_eq!(web["ansible_user"], "deploy");
    assert_eq!(web["ansible_ssh_common_args"], "-o ProxyJump=jump@bastion.example.com:2222");
    assert_eq!(doc["_meta"]["hostvars"]["bastion"]["ansible_port"], 2222);
    for g in ["web", "db", "prod", "nginx"] {
        assert_eq!(doc[g]["hosts"][0], "web-01---prod", "{g}");
    }
}

/// Наш разбор INI и YAML даёт те же хосты и переменные, что и Ansible.
#[test]
fn our_inventory_parser_agrees_with_ansible() {
    if !have("ansible-inventory") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let ini = "solo ansible_host=10.9.9.9\n[web]\nweb[08:11] ansible_port=2222\nn[1:5:2] color='light blue' # c\n[db]\ndb-[a:c] ansible_user=pg\n\
               [prod:children]\nweb\ndb\n[prod:vars]\nansible_user=ops\nregion=eu\n[web:vars]\nregion=us\n[all:vars]\nregion=any\nzone=z\n";
    let yml = "all:\n  hosts:\n    solo: {ansible_host: 10.9.9.9}\n  vars: {region: any, zone: z}\n  children:\n    prod:\n      vars: {ansible_user: ops, region: eu}\n      children:\n        web:\n          hosts:\n            web[08:11]: {ansible_port: 2222}\n          vars: {region: us}\n        db:\n          hosts:\n            db-[a:c]: {ansible_user: pg}\n";
    for (name, text) in [("i.ini", ini), ("i.yml", yml)] {
        let file = dir.path().join(name);
        std::fs::write(&file, text).unwrap();
        let doc = inventory(&file);
        let hosts = doc["_meta"]["hostvars"].as_object().unwrap();
        let p = parse(Source::Ansible, &input(text.as_bytes(), name)).unwrap();
        assert_eq!(p.items.len(), hosts.len(), "{doc}");
        for (host, vars) in hosts {
            let i = by_title(&p, host);
            let var = |n: &str| match &vars[n] {
                serde_json::Value::Null => String::new(),
                serde_json::Value::String(s) => s.clone(),
                v => v.to_string(),
            };
            assert_eq!(i.patch.username.clone().unwrap_or_default(), var("ansible_user"), "{name} {host}");
            assert_eq!(attr(i, "port"), var("ansible_port"), "{name} {host}");
            for v in ["region", "zone", "color"] {
                assert_eq!(attr(i, &format!("var.{v}")), var(v), "{name} {host} {v}");
            }
        }
    }
}

#[test]
fn puttygen_keys() {
    if !have("puttygen") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let key = sshkey::generate(KeyAlgorithm::Ed25519, "from arsenal").unwrap();
    let fingerprint = sshkey::info(&key).unwrap().fingerprint;
    let (src, phrase) = (dir.path().join("k"), dir.path().join("phrase"));
    std::fs::write(&src, sshkey::to_openssh(&key, None).unwrap().as_bytes()).unwrap();
    std::fs::write(&phrase, "ppk phrase").unwrap();
    for version in ["2", "3"] {
        for locked in [false, true] {
            let out = dir.path().join(format!("{version}{locked}.ppk"));
            let param = format!("version={version}");
            let mut args = vec![path(&src), "-O", "private", "-o", path(&out), "--ppk-param", &param];
            if locked {
                args.extend(["--new-passphrase", path(&phrase)]);
            }
            tool("puttygen", &args, "");
            let bytes = std::fs::read(&out).unwrap();
            let go =
                |password| parse(Source::Auto, &Input { bytes: &bytes, file_name: "work.ppk", password, mapping: None }).unwrap();
            let p = go(locked.then_some("ppk phrase"));
            let i = &p.items[0];
            assert_eq!((p.source, i.kind, i.error.as_deref()), (Source::Putty, Kind::SshKey, None));
            assert_eq!(attr(i, "fingerprint"), fingerprint);
            // Сохранённый ключ снова открывается своей фразой.
            let saved = i.patch.secrets.get("Password").map(|s| s.as_str());
            assert_eq!(saved.is_some(), locked);
            let stored = sshkey::parse(secret(i, "private_key"), saved).unwrap();
            assert_eq!(sshkey::info(&stored).unwrap().fingerprint, fingerprint);
            if locked {
                for wrong in [None, Some("no")] {
                    assert!(go(wrong).items[0].error.is_some());
                }
            }
        }
    }
}

#[test]
fn ssh_keygen_keys() {
    if !have("ssh-keygen") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for (kind, bits, format) in [
        ("ed25519", "256", "RFC4716"),
        ("rsa", "3072", "RFC4716"),
        ("rsa", "2048", "PEM"),
        ("rsa", "2048", "PKCS8"),
        ("ecdsa", "256", "RFC4716"),
    ] {
        let f = dir.path().join(format!("{kind}{format}{bits}"));
        tool("ssh-keygen", &["-q", "-t", kind, "-b", bits, "-N", "", "-C", "c", "-f", path(&f), "-m", format], "");
        let print = tool("ssh-keygen", &["-l", "-f", path(&f)], "");
        let p = parse(Source::Auto, &input(&std::fs::read(&f).unwrap(), "k")).unwrap();
        let i = &p.items[0];
        assert_eq!(i.error, None, "{kind} {format}");
        assert_eq!(print.split(' ').nth(1).unwrap(), attr(i, "fingerprint"));
        // ssh-keygen читает то, что мы сохраним.
        let back = dir.path().join("back");
        std::fs::write(&back, secret(i, "private_key")).unwrap();
        tool("chmod", &["600", path(&back)], "");
        let public = tool("ssh-keygen", &["-y", "-f", path(&back)], "");
        let body = |s: &str| s.split_whitespace().nth(1).unwrap().to_owned();
        assert_eq!(body(&public), body(attr(i, "public_key")), "{kind} {format}");
    }
}

fn fingerprint(key: &ssh_key::PrivateKey) -> String {
    sshkey::info(key).unwrap().fingerprint
}

#[test]
fn puttygen_reads_our_ppk() {
    if !have("puttygen") || !have("ssh-keygen") {
        return;
    }
    let mut s = sample();
    let dir = s.dir.path().to_owned();
    let (good, wrong, empty) = (dir.join("good"), dir.join("wrong"), dir.join("empty"));
    std::fs::write(&good, "фраза ppk").unwrap();
    std::fs::write(&wrong, "нет").unwrap();
    std::fs::write(&empty, "").unwrap();
    // Несколько ключей каждого типа: у чисел RSA и ECDSA бывает разное число старших нулей.
    let kinds = [("ed25519", "256", 3), ("rsa", "2048", 4), ("rsa", "4096", 1), ("ecdsa", "256", 4), ("ecdsa", "521", 4)];
    for (kind, bits, count) in kinds {
        for n in 0..count {
            let f = dir.join(format!("{kind}{bits}-{n}"));
            tool("ssh-keygen", &["-q", "-t", kind, "-b", bits, "-N", "", "-C", "с пробелом", "-f", path(&f)], "");
            let want = tool("ssh-keygen", &["-l", "-f", path(&f)], "");
            let want = want.split(' ').nth(1).unwrap();
            let text = std::fs::read_to_string(&f).unwrap();
            let id = s.vault.add_entry(Kind::SshKey, None, &patch("k", "", &[], &[("private_key", &text)])).unwrap();
            for password in [None, Some("фраза ppk")] {
                let ppk = dir.join("out.ppk");
                std::fs::write(&ppk, export(Format::Ppk, &s.vault, &[id], password).unwrap()).unwrap();
                let back = dir.join("back");
                let _ = std::fs::remove_file(&back);
                let mut args = vec![path(&ppk), "-O", "private-openssh-new", "-o", path(&back)];
                args.extend(["--new-passphrase", path(&empty)]);
                if password.is_some() {
                    let bad = [&args[..], &["--old-passphrase", path(&wrong)]].concat();
                    let bad = Command::new("puttygen").args(bad).stdin(Stdio::null()).output().unwrap();
                    assert!(!bad.status.success(), "чужая фраза не подходит");
                    args.extend(["--old-passphrase", path(&good)]);
                }
                tool("puttygen", &args, "");
                tool("chmod", &["600", path(&back)], "");
                let got = tool("ssh-keygen", &["-l", "-f", path(&back)], "");
                assert_eq!(got.split(' ').nth(1).unwrap(), want, "{kind} {bits}");
                // Закрытая часть та же самая, а не только отпечаток.
                let (a, b) =
                    (parse_key(&text, None).unwrap(), parse_key(&std::fs::read_to_string(&back).unwrap(), None).unwrap());
                assert!(a.key_data() == b.key_data());
                assert_eq!(b.comment().to_string(), "с пробелом");
            }
        }
    }
}

#[test]
fn parse_key_reads_puttygen_files() {
    if !have("puttygen") || !have("ssh-keygen") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let phrase = dir.path().join("phrase");
    std::fs::write(&phrase, "ppk").unwrap();
    for (kind, bits) in [("ed25519", "256"), ("rsa", "2048"), ("ecdsa", "384")] {
        let src = dir.path().join(kind);
        tool("ssh-keygen", &["-q", "-t", kind, "-b", bits, "-N", "", "-f", path(&src)], "");
        let want = parse_key(&std::fs::read_to_string(&src).unwrap(), None).unwrap();
        for version in ["version=2", "version=3", "version=3,kdf=argon2d"] {
            let out = dir.path().join("x.ppk");
            let args = [path(&src), "-O", "private", "-o", path(&out), "--ppk-param", version];
            tool("puttygen", &[&args[..], &["--new-passphrase", path(&phrase)]].concat(), "");
            let text = std::fs::read_to_string(&out).unwrap();
            assert!(parse_key(&text, Some("ppk")).unwrap().key_data() == want.key_data(), "{kind} {version}");
            assert!(matches!(parse_key(&text, None), Err(Error::PasswordRequired)));
            assert!(matches!(parse_key(&text, Some("x")), Err(Error::WrongPassword)), "{kind} {version}");
        }
    }
}

/// Все форматы PEM, которые пишут ssh-keygen и openssl.
#[test]
fn parse_key_reads_pem() {
    if !have("ssh-keygen") || !have("openssl") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("k");
    let check = |name: &str, want: &str, locked: bool| {
        let text = std::fs::read_to_string(&f).unwrap();
        if locked {
            assert!(matches!(parse_key(&text, None), Err(Error::PasswordRequired)), "{name}");
            for wrong in ["x", "right "] {
                assert!(matches!(parse_key(&text, Some(wrong)), Err(Error::WrongPassword)), "{name}");
            }
        }
        // Лишняя фраза у открытого ключа не мешает.
        let key = parse_key(&text, Some("right")).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(fingerprint(&key), want, "{name}");
        assert!(!key.is_encrypted());
        if !locked {
            assert_eq!(fingerprint(&parse_key(&text.replace('\n', "\r\n"), None).unwrap()), want, "{name} CRLF");
        }
        let p = parse(Source::Auto, &Input { bytes: text.as_bytes(), file_name: "k", password: Some("right"), mapping: None })
            .unwrap();
        assert_eq!((p.items[0].error.as_deref(), attr(&p.items[0], "fingerprint")), (None, want), "{name}");
    };
    for (kind, bits) in [("rsa", "2048"), ("ecdsa", "256"), ("ecdsa", "384"), ("ecdsa", "521"), ("ed25519", "256")] {
        for format in ["RFC4716", "PEM", "PKCS8"] {
            for phrase in ["", "right"] {
                let _ = std::fs::remove_file(&f);
                tool("ssh-keygen", &["-q", "-t", kind, "-b", bits, "-N", phrase, "-m", format, "-f", path(&f)], "");
                let want = tool("ssh-keygen", &["-l", "-f", path(&f.with_extension("pub"))], "");
                check(&format!("{kind} {bits} {format} {phrase}"), want.split(' ').nth(1).unwrap(), !phrase.is_empty());
            }
        }
    }
    let rsa = dir.path().join("rsa");
    tool("ssh-keygen", &["-q", "-t", "rsa", "-b", "2048", "-N", "", "-m", "PEM", "-f", path(&rsa)], "");
    let want = fingerprint(&parse_key(&std::fs::read_to_string(&rsa).unwrap(), None).unwrap());
    let pass = ["-passout", "pass:right", "-in", path(&rsa), "-out", path(&f)];
    for cipher in ["-aes128", "-aes192", "-aes256", "-des3"] {
        tool("openssl", &[&["rsa", "-traditional", cipher], &pass[..]].concat(), "");
        check(cipher, &want, true);
    }
    for kdf in [&["-v2", "aes-256-cbc"][..], &["-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA1"], &["-v2", "des3"], &["-scrypt"]] {
        tool("openssl", &[&["pkcs8", "-topk8"], kdf, &pass[..]].concat(), "");
        check(&kdf.join(" "), &want, true);
    }
    // Перед ключом EC openssl пишет блок параметров.
    tool("openssl", &["ecparam", "-name", "prime256v1", "-genkey", "-out", path(&f)], "");
    let text = std::fs::read_to_string(&f).unwrap();
    assert!(text.starts_with("-----BEGIN EC PARAMETERS-----"));
    let public = tool("ssh-keygen", &["-y", "-f", path(&f)], "");
    std::fs::write(dir.path().join("p"), public).unwrap();
    let want = tool("ssh-keygen", &["-l", "-f", path(&dir.path().join("p"))], "");
    check("ec params", want.split(' ').nth(1).unwrap(), false);

    // LibreSSL в macOS пишет вместо имени кривой её полное описание.
    let named = dir.path().join("named");
    for curve in ["prime256v1", "secp384r1", "secp521r1"] {
        let explicit = ["ecparam", "-name", curve, "-genkey", "-noout", "-param_enc", "explicit", "-out", path(&f)];
        tool("openssl", &explicit, "");
        tool("openssl", &["ec", "-in", path(&f), "-param_enc", "named_curve", "-out", path(&named)], "");
        let want = fingerprint(&parse_key(&std::fs::read_to_string(&named).unwrap(), None).unwrap());
        check(&format!("{curve} explicit"), &want, false);
        let pkcs8 = dir.path().join("pkcs8");
        tool("openssl", &["pkcs8", "-topk8", "-nocrypt", "-in", path(&f), "-out", path(&pkcs8)], "");
        std::fs::copy(&pkcs8, &f).unwrap();
        check(&format!("{curve} explicit PKCS8"), &want, false);
    }
    tool("openssl", &["ecparam", "-name", "secp256k1", "-genkey", "-noout", "-param_enc", "explicit", "-out", path(&f)], "");
    assert!(parse_key(&std::fs::read_to_string(&f).unwrap(), None).is_err(), "описание чужой кривой не принимается за P-256");

    // Отказ вместо долгих вычислений и для неподдерживаемых способов.
    tool("openssl", &[&["pkcs8", "-topk8", "-iter", "16777216"], &pass[..]].concat(), "");
    let reject = |what: &str| {
        let at = std::time::Instant::now();
        let r = parse_key(&std::fs::read_to_string(&f).unwrap(), Some("right"));
        assert!(matches!(r, Err(Error::Unsupported(_))), "{what}");
        assert!(at.elapsed().as_millis() < 500, "{what}");
    };
    reject("PBKDF2");
    // openssl сам не пишет таких параметров, поэтому меняем p в готовом файле: N = 16384, r = 8, p = 1.
    tool("openssl", &[&["pkcs8", "-topk8", "-scrypt"], &pass[..]].concat(), "");
    let text = std::fs::read_to_string(&f).unwrap();
    let body: String = text.lines().filter(|l| !l.starts_with('-')).collect();
    let mut der = STANDARD.decode(body).unwrap();
    let cost = [2u8, 2, 0x40, 0, 2, 1, 8, 2, 1, 1];
    let at = der.windows(cost.len()).position(|w| w == cost).unwrap();
    der[at + 9] = 0x7F;
    let (begin, end) = ("-----BEGIN ENCRYPTED PRIVATE KEY-----", "-----END ENCRYPTED PRIVATE KEY-----");
    std::fs::write(&f, format!("{begin}\n{}\n{end}\n", STANDARD.encode(der))).unwrap();
    reject("scrypt");
    tool("openssl", &[&["pkcs8", "-topk8", "-v1", "PBE-SHA1-3DES"], &pass[..]].concat(), "");
    reject("PBES1");
    tool("openssl", &["ecparam", "-name", "secp256k1", "-genkey", "-noout", "-out", path(&f)], "");
    assert!(parse_key(&std::fs::read_to_string(&f).unwrap(), None).is_err(), "чужая кривая не принимается за P-256");
}
