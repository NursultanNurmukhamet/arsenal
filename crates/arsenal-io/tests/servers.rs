//! Импорт источников с серверами, ключами и переменными окружения.

mod common;

use arsenal_core::{
    model::Kind,
    sshkey::{self, KeyAlgorithm},
};
use arsenal_io::*;
use common::*;

const NEEDS_PHRASE: &str = "ключ зашифрован, нужна парольная фраза";

#[test]
fn ssh_dir() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".ssh");
    let w = |n: &str, t: &str| {
        let p = dir.join(n);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, t).unwrap();
    };
    let key = sshkey::generate(KeyAlgorithm::Ed25519, "me@pc").unwrap();
    w("id_ed25519", &sshkey::to_openssh(&key, None).unwrap());
    w("id_ed25519.pub", &sshkey::info(&key).unwrap().public_key);
    w("keys/locked", &sshkey::to_openssh(&key, Some("right")).unwrap());
    w("known_hosts", "x ssh-ed25519 AAAA\n");
    w("broken", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n");
    std::fs::write(home.path().join("outside"), "Host leaked\n  HostName leaked.example\n").unwrap();
    w("conf.d/a.conf", "Host inc\n  HostName inc.example\n  User fromInclude\n");
    w(
        "config",
        "Include conf.d/*.conf ../outside\nHost web web.alias\n  HostName=%h.example.com\n  User \"root\"\n  Port 2222\n  IdentityFile ~/.ssh/id_ed25519\n  ProxyJump ops@jump.example:2200,bastion\n\
         Host bastion\n  HostName 10.0.0.1\n  IdentityFile %d/.ssh/keys/locked\n\
         Host *.wild !x\n  User nope\n\
         Host evil\n  HostName -oProxyCommand=calc\n\
         Match host web\n  User matched\n\
         Host *\n  User last\n",
    );
    let p = parse_ssh_dir(&dir, None).unwrap();
    assert!(p.plaintext);
    let keys: Vec<_> = p.items.iter().filter(|i| i.kind == Kind::SshKey).collect();
    assert_eq!(keys.len(), 3);
    let k = by_title(&p, "id_ed25519");
    assert_eq!(k.error, None);
    let locked = keys.iter().find(|i| title(i).ends_with("locked")).unwrap();
    assert_eq!(locked.error.as_deref(), Some(NEEDS_PHRASE));
    assert!(by_title(&p, "broken").error.is_some());
    assert!(p.items.iter().all(|i| title(i) != "leaked"), "Include за пределы папки запрещён");

    let web = by_title(&p, "web");
    assert_eq!((attr(web, "host"), attr(web, "port"), web.patch.username.as_deref()), ("web.example.com", "2222", Some("root")));
    assert_eq!(title(&p.items[web.key_ref.unwrap()]), "id_ed25519");
    let bastion = &p.items[web.jump_ref.unwrap()];
    assert_eq!((title(bastion), bastion.patch.username.as_deref()), ("bastion", Some("last")));
    assert!(title(&p.items[bastion.key_ref.unwrap()]).ends_with("locked"));
    assert_eq!(attr(by_title(&p, "inc"), "host"), "inc.example");
    assert!(p.items.iter().all(|i| !title(i).contains('*')));
    assert_eq!(by_title(&p, "evil").error.as_deref(), Some("недопустимое имя хоста"));
    assert_accepted(&p);

    let p = parse_ssh_dir(&dir, Some("right")).unwrap();
    let locked = p.items.iter().find(|i| title(i).ends_with("locked")).unwrap();
    assert_eq!((secret(locked, "Password"), locked.error.as_deref()), ("right", None));
    assert!(parse_ssh_dir(&home.path().join("нет"), None).is_err());
}

#[cfg(unix)]
#[test]
fn ssh_dir_ignores_links_outside() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".ssh");
    std::fs::create_dir(&dir).unwrap();
    let key = sshkey::generate(KeyAlgorithm::Ed25519, "").unwrap();
    std::fs::write(home.path().join("other"), sshkey::to_openssh(&key, None).unwrap().as_bytes()).unwrap();
    std::fs::write(home.path().join("conf"), "Host leaked\n  HostName x.example\n").unwrap();
    std::os::unix::fs::symlink(home.path().join("other"), dir.join("link")).unwrap();
    std::os::unix::fs::symlink(home.path().join("conf"), dir.join("linked.conf")).unwrap();
    std::os::unix::fs::symlink(&dir, dir.join("loop")).unwrap();
    std::fs::write(dir.join("config"), "Include linked.conf\nHost ok\n  HostName ok.example\n").unwrap();
    let p = parse_ssh_dir(&dir, None).unwrap();
    let (bad, good): (Vec<_>, Vec<_>) = p.items.iter().partition(|i| i.error.is_some());
    assert_eq!(good.into_iter().map(title).collect::<Vec<_>>(), ["ok"]);
    assert_eq!(bad.into_iter().map(title).collect::<Vec<_>>(), ["Include linked.conf"]);
}

#[test]
fn old_pem_rsa_key() {
    use rsa::pkcs1::EncodeRsaPrivateKey;
    let key = rsa::PrivateKey::new(&mut rand::rng(), 2048).unwrap();
    let pem = key.to_pkcs1_pem(Default::default()).unwrap();
    let p = parse(Source::Auto, &input(pem.as_bytes(), "aws.pem")).unwrap();
    assert_eq!((p.source, p.items[0].kind, p.items[0].error.as_deref()), (Source::SshDir, Kind::SshKey, None));
    assert!(secret(&p.items[0], "private_key").starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
}

#[test]
fn known_hosts() {
    let p = run(
        Source::Auto,
        "# comment\nweb.example,10.0.0.1 ssh-ed25519 AAAAC3Nz\nweb.example ssh-rsa AAAAB3Nz\n[git.example]:2222 ssh-ed25519 AAAAC3Nz\n\
         |1|abc=|def= ssh-ed25519 AAAAC3Nz\n|1|abd=|def= ssh-ed25519 AAAAC3Nz\n@revoked * ssh-rsa AAAA\n*.example ssh-rsa AAAA\n",
    );
    assert_eq!(p.source, Source::KnownHosts);
    assert!(!p.plaintext);
    assert_eq!(attr(by_title(&p, "web.example"), "host"), "web.example");
    assert_eq!(attr(by_title(&p, "git.example"), "port"), "2222");
    assert_eq!(p.items.iter().filter(|i| i.error.is_none()).count(), 2);
    let hashed = p.items.iter().filter_map(|i| i.error.as_ref()).any(|e| e.contains('2'));
    assert!(hashed, "число скрытых строк сообщается");
}

#[test]
fn ansible_ini() {
    let p = run(
        Source::Auto,
        "lonely ansible_host=10.0.0.9 # comment\n\n[web]\nweb[01:03:2].example ansible_user=\"deploy user\"\napp-[a:b] ansible_port=2222 ansible_password='s e#c'\n\n\
         [db]\ndb1:2200 color=blue ansible_ssh_common_args='-o ProxyJump=lonely'\n[prod:children]\nweb\ndb\n[prod:vars]\nansible_user=ops\nregion=\"eu\"\napi_token=tok\n\
         [loop:children]\nloop2\n[loop2:children]\nloop\n[web]\nbad line here\n[x:unknown]\nignored\n",
    );
    assert_eq!(p.source, Source::Ansible);
    assert!(p.plaintext);
    assert_eq!(attr(by_title(&p, "lonely"), "host"), "10.0.0.9");
    assert!(by_title(&p, "web01.example").error.is_some(), "пробел в имени пользователя");
    by_title(&p, "web03.example");
    let a = by_title(&p, "app-a");
    assert_eq!((attr(a, "port"), secret(a, "Password"), a.patch.username.as_deref()), ("2222", "s e#c", Some("ops")));
    assert_eq!((attr(a, "var.region"), secret(a, "api_token")), ("eu", "tok"));
    assert_eq!(attr(a, "ansible_groups").split(',').count(), 2);
    let d = by_title(&p, "db1");
    assert_eq!((attr(d, "port"), attr(d, "var.color")), ("2200", "blue"));
    assert_eq!(title(&p.items[d.jump_ref.unwrap()]), "lonely");
    assert_eq!(p.items.iter().filter(|i| title(i).starts_with("Строка")).count(), 2);
    assert!(parse(Source::Ansible, &input(b"[a]\nx[1:99999][1:99999]\n", "hosts")).is_err());
}

#[test]
fn ansible_yaml() {
    let p = run(
        Source::Auto,
        "---\nall:\n  vars: &v\n    ansible_user: ops\n    region: eu\n  hosts:\n    mail.example.com:\n  children:\n    web:\n      hosts:\n        \"web[1:2]\":\n          ansible_port: 2222\n          ansible_password: !vault |\n            $ANSIBLE_VAULT;1.1;AES256\n            3333\n      vars:\n        <<: *v\n        ansible_user: deploy\n    nested:\n      children:\n        web:\n    odd:\n      strange: 1\n",
    );
    assert_eq!(p.source, Source::Ansible);
    assert_eq!(by_title(&p, "mail.example.com").patch.username.as_deref(), Some("ops"));
    let w = by_title(&p, "web1");
    assert_eq!((attr(w, "port"), w.patch.username.as_deref(), attr(w, "var.region")), ("2222", Some("deploy"), "eu"));
    assert!(w.patch.notes.as_deref().unwrap().contains("ansible_password"));
    assert_eq!(secret(w, "Password"), "");
    assert_eq!(attr(w, "ansible_groups"), "nested,web");
    assert!(by_title(&p, "Группа odd").error.is_some());

    let mut bomb = String::from("a0: &a0 [x,x,x,x,x,x,x,x,x]\n");
    for n in 1..12 {
        bomb += &format!("a{n}: &a{n} [{}]\n", vec![format!("*a{}", n - 1); 9].join(","));
    }
    for bad in [bomb, "[".repeat(100_000), "a: *b".into(), "a: &a [*a]".into(), String::new(), "{a: 1".into()] {
        let r = parse(Source::Ansible, &input(bad.as_bytes(), "i.yml"));
        assert!(r.is_err(), "{}", &bad[..bad.len().min(20)]);
    }
}

#[test]
fn putty_reg_and_sessions() {
    let root = r"[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions";
    let reg = format!(
        "Windows Registry Editor Version 5.00\r\n\r\n{root}]\r\n\r\n{root}\\My%20server]\r\n\
         \"HostName\"=\"root@10.0.0.2\"\r\n\"PortNumber\"=dword:000008ae\r\n\"Protocol\"=\"ssh\"\r\n\
         \"PublicKeyFile\"=\"C:\\\\k\\\\a.ppk\"\r\n\r\n{root}\\old]\r\n\"HostName\"=\"t\"\r\n\"Protocol\"=\"telnet\"\r\n"
    );
    let wide: Vec<u8> = [0xFF, 0xFE].into_iter().chain(reg.encode_utf16().flat_map(u16::to_le_bytes)).collect();
    let p = parse(Source::Auto, &input(&wide, "putty.reg")).unwrap();
    assert_eq!(p.source, Source::Putty);
    let s = by_title(&p, "My server");
    assert_eq!((attr(s, "host"), attr(s, "port"), s.patch.username.as_deref()), ("10.0.0.2", "2222", Some("root")));
    assert!(s.patch.notes.as_deref().unwrap().contains(r"C:\k\a.ppk"));
    assert!(p.items.iter().all(|i| title(i) != "old" || i.error.is_some()));

    let key = sshkey::generate(KeyAlgorithm::Ed25519, "").unwrap();
    let text = sshkey::to_openssh(&key, None).unwrap();
    let session = |name: &str| PuttySession {
        name: name.into(),
        host: format!("{name}.example"),
        key_file: r"C:\keys\work.ppk".into(),
        key: Some(text.clone()),
        ..PuttySession::default()
    };
    let p = parse_putty_sessions(&[session("a"), session("b")]);
    assert_eq!(p.items.len(), 3, "общий ключ импортируется один раз");
    let (a, b) = (by_title(&p, "a"), by_title(&p, "b"));
    assert_eq!(a.key_ref, b.key_ref);
    assert_eq!(p.items[a.key_ref.unwrap()].kind, Kind::SshKey);
}

#[test]
fn dotenv_syntax() {
    let text = b"# c\nexport A=1\nB = two words # note\nC=\"x\\n\\\"y\\\" \\$z\" # tail\nD='raw \\n $x'\nE=\"line1\nline2\"\nEMPTY=\nF=a#b\n2BAD=x\nno equals\nG='open\n";
    let p = parse(Source::Auto, &input(text, "prod.env")).unwrap();
    assert_eq!(p.source, Source::Dotenv);
    let i = by_title(&p, "prod.env");
    assert_eq!(i.kind, Kind::Env);
    for (n, v) in [("A", "1"), ("B", "two words"), ("C", "x\n\"y\" $z"), ("D", "raw \\n $x"), ("E", "line1\nline2"), ("F", "a#b")]
    {
        assert_eq!(secret(i, &format!("env.{n}")), v, "{n}");
    }
    assert!(i.patch.notes.as_deref().unwrap().contains("EMPTY"));
    assert_eq!(p.items.iter().filter(|i| i.error.is_some()).count(), 3);
}

#[test]
fn parse_key_limits() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use hmac::{Hmac, KeyInit, Mac};
    let key = sshkey::generate(KeyAlgorithm::Ed25519, "c").unwrap();
    let locked = sshkey::to_openssh(&key, Some("p")).unwrap();
    assert!(parse_key(&locked, Some("p")).is_ok());
    assert!(matches!(parse_key(&locked, None), Err(Error::PasswordRequired)));
    assert!(matches!(parse_key(&locked, Some("")), Err(Error::PasswordRequired)));
    assert!(matches!(parse_key(&locked, Some("q")), Err(Error::WrongPassword)));

    // Число раундов bcrypt стоит сразу после 16 байт соли.
    let body: String = locked.lines().filter(|l| !l.starts_with('-')).collect();
    let mut raw = STANDARD.decode(body).unwrap();
    let at = (0..raw.len() - 28).find(|n| raw[*n..n + 8] == [0, 0, 0, 24, 0, 0, 0, 16]).unwrap() + 24;
    raw[at..at + 4].copy_from_slice(&500_000u32.to_be_bytes());
    let lines: Vec<String> = STANDARD.encode(raw).as_bytes().chunks(70).map(|c| String::from_utf8(c.to_vec()).unwrap()).collect();
    let slow = format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n", lines.join("\n"));
    assert!(matches!(parse_key(&slow, Some("p")), Err(Error::Unsupported(_))));

    let ppk = "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\nComment: c\nPublic-Lines: 0\nKey-Derivation: Argon2id\n\
               Argon2-Memory: 1048576\nArgon2-Passes: 1000\nArgon2-Parallelism: 1\nArgon2-Salt: 00\nPrivate-Lines: 0\nPrivate-MAC: 00\n";
    assert!(matches!(parse_key(ppk, Some("p")), Err(Error::Unsupported(_))));
    assert!(matches!(parse_key(&"x".repeat(100_000), None), Err(Error::TooLarge(_))));
    for bad in ["", "текст", "-----BEGIN PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"] {
        assert!(parse_key(bad, None).is_err());
    }

    // У .ppk без шифрования MAC может посчитать кто угодно; чужая открытая часть не принимается.
    let other = sshkey::generate(KeyAlgorithm::Ed25519, "").unwrap();
    let file = |public: &[u8]| {
        let mut private = vec![0, 0, 0, 32];
        private.extend_from_slice(key.key_data().ed25519().unwrap().private.as_ref());
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&[]).unwrap();
        for part in [b"ssh-ed25519", &b"none"[..], b"c", public, &private] {
            mac.update(&(part.len() as u32).to_be_bytes());
            mac.update(part);
        }
        let tag: String = mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect();
        format!(
            "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: c\nPublic-Lines: 1\n{}\nPrivate-Lines: 1\n{}\nPrivate-MAC: {tag}\n",
            STANDARD.encode(public),
            STANDARD.encode(&private),
        )
    };
    assert!(parse_key(&file(&key.public_key().to_bytes().unwrap()), None).is_ok());
    assert!(matches!(parse_key(&file(&other.public_key().to_bytes().unwrap()), None), Err(Error::Format(_))));
}

#[test]
fn gitlab_variables() {
    let json = r#"[
        {"variable_type":"env_var","key":"DB_PASSWORD","value":"s3cr3t-db","protected":true,"masked":true,"environment_scope":"*"},
        {"variable_type":"file","key":"KUBECONFIG","value":"apiVersion: v1\nkind: Config","environment_scope":"production"},
        {"variable_type":"env_var","key":"API_TOKEN","value":"tok-prod","environment_scope":"production"},
        {"variable_type":"env_var","key":"EMPTY","value":"","environment_scope":"*"},
        {"variable_type":"env_var","key":"HIDDEN","value":null,"hidden":true,"environment_scope":"*"},
        {"variable_type":"env_var","key":"bad name","value":"leak-me","environment_scope":"*"},
        {"variable_type":"env_var","key":"ONLY_HIDDEN","value":null,"hidden":true,"environment_scope":"review/*"}
    ]"#;
    let p =
        parse(Source::Gitlab, &Input { bytes: json.as_bytes(), file_name: "acme/shop", password: None, mapping: None }).unwrap();
    assert!(p.plaintext && p.source == Source::Gitlab);
    let titles: Vec<_> = p.items.iter().map(|i| i.patch.title.clone().unwrap()).collect();
    assert_eq!(titles, ["acme/shop", "acme/shop (production)", "bad name", "acme/shop (review/*)"]);
    assert!(p.items[3].error.as_deref().unwrap().contains("ONLY_HIDDEN") && p.items[3].patch.secrets.is_empty());
    let all = &p.items[0];
    assert_eq!(all.patch.secrets["env.DB_PASSWORD"].as_str(), "s3cr3t-db");
    assert_eq!(all.patch.secrets.len(), 1);
    let notes = all.patch.notes.clone().unwrap();
    assert!(notes.contains("EMPTY") && notes.contains("HIDDEN (скрыта в GitLab)"), "{notes}");
    let prod = &p.items[1];
    assert_eq!(prod.patch.secrets["env.API_TOKEN"].as_str(), "tok-prod");
    assert!(prod.patch.secrets["env.KUBECONFIG"].contains("kind: Config"));
    assert!(prod.patch.notes.clone().unwrap().contains("KUBECONFIG"));
    assert!(p.items[2].error.is_some() && p.items[2].patch.secrets.is_empty());
    // Значения не попадают ни в ошибки, ни в заметки.
    for i in &p.items {
        let text = format!("{:?} {:?} {:?}", i.error, i.patch.notes, i.patch.title);
        assert!(!text.contains("s3cr3t") && !text.contains("tok-prod") && !text.contains("leak-me"), "{text}");
    }
    let bad =
        Input { bytes: b"{\"message\":\"401 Unauthorized secret-in-body\"}", file_name: "x", password: None, mapping: None };
    let e = parse(Source::Gitlab, &bad).err().unwrap();
    assert!(!format!("{e} {e:?}").contains("secret-in-body"));
}
