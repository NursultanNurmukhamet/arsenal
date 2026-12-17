//! Ни один разбор не паникует ни на каких байтах.

mod common;

use arsenal_io::{Input, Source, detect, parse, parse_key, parse_ssh_dir};
use common::{assert_accepted, input, sample};
use proptest::prelude::*;

fn check(bytes: &[u8], name: &str, sources: &[Source]) {
    detect(&input(bytes, name));
    for s in sources {
        if let Ok(p) = parse(*s, &Input { bytes, file_name: name, password: Some("demo"), mapping: None }) {
            // Ссылки всегда указывают внутрь списка.
            for i in &p.items {
                assert!(i.key_ref.into_iter().chain(i.jump_ref).all(|r| r < p.items.len()));
            }
        }
    }
}

/// Портит известный файл: обрезает, меняет, вставляет и удаляет байты.
fn mutate(seed: &[u8], edits: &[(prop::sample::Index, u8, u8)], cut: Option<prop::sample::Index>) -> Vec<u8> {
    let mut out = seed.to_vec();
    for (at, op, byte) in edits {
        if out.is_empty() {
            break;
        }
        let n = at.index(out.len());
        match op % 3 {
            0 => out[n] = *byte,
            1 => out.insert(n, *byte),
            _ => drop(out.remove(n)),
        }
    }
    if let Some(c) = cut.filter(|_| !out.is_empty()) {
        out.truncate(c.index(out.len()));
    }
    out
}

const TEXTS: &[(Source, &str)] = &[
    (
        Source::KeepassXml,
        "<KeePassFile><Meta><Binaries><Binary ID=\"0\" Compressed=\"True\">H4sI</Binary></Binaries></Meta><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Name>a&amp;&#65;</Name><Entry><Tags>a;b</Tags><Times><Expires>True</Expires><ExpiryTime>AAAAAAAAAAA=</ExpiryTime></Times><String><Key>URL</Key><Value>ssh://u@h:1</Value></String><Binary><Key>k</Key><Value Ref=\"0\"/></Binary></Entry><![CDATA[x]]></Group></Root></KeePassFile>",
    ),
    (
        Source::KeepassCsv,
        "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\"\n\"R/a\",\"t\",\"u\",\"p\",\"ssh://[::1]:5\",\"n\",\"o\"\n",
    ),
    (
        Source::BitwardenJson,
        "{\"encrypted\":false,\"folders\":[{\"id\":\"1\",\"name\":\"a/b\"}],\"items\":[{\"id\":\"2\",\"folderId\":\"1\",\"type\":1,\"name\":\"n\",\"fields\":[{\"name\":\"arsenal.type\",\"value\":\"server\",\"type\":0},{\"name\":\"arsenal.jump\",\"value\":\"2\",\"type\":0}],\"login\":{\"uris\":[{\"uri\":\"ssh://x\"}]}}]}",
    ),
    (Source::BitwardenJson, include_str!("fixtures/bitwarden_argon2id.json")),
    (
        Source::BitwardenCsv,
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\na,1,login,n,x,\"a: b\",0,\"u,v\",u,p,t\n",
    ),
    (Source::OnepasswordCsv, "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\na,b,c,d,e,true,true,g;h,i\n"),
    (
        Source::LastpassCsv,
        "url,username,password,totp,extra,name,grouping,fav\nhttp://sn,,,,\"NoteType:Server\nHostname:h\nNotes:x\",n,a\\b,1\n",
    ),
    (Source::BrowserCsv, "name,url,username,password,note\na,https://b/c,d,e,f\n"),
    (
        Source::SshDir,
        "Include a\nHost a b *.c !d\n HostName %h.x%%\n User \"u\\\\v\"\n ProxyJump x@y:1,a\n Port=5\nMatch all\n User q\n",
    ),
    (
        Source::SshDir,
        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----END OPENSSH PRIVATE KEY-----\n",
    ),
    (
        Source::SshDir,
        "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----\n",
    ),
    (Source::KnownHosts, "a,b ssh-ed25519 AAAA\n[h]:2 ssh-rsa AAAA\n|1|a|b ssh-rsa AAAA\n@revoked x y z\n"),
    (Source::Ansible, "a ansible_host=1 b='c d'\n[g]\nx[01:10:2]y[a:c] p=1\n[g:vars]\nk=v\n[p:children]\ng\n"),
    (
        Source::Ansible,
        "all:\n  hosts: &h\n    a[1:3]: {ansible_port: 5, p: !vault x}\n  children:\n    g:\n      hosts: *h\n      vars:\n        <<: {a: b}\n",
    ),
    (
        Source::Putty,
        "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\nComment: c\nPublic-Lines: 1\nAAAA\nKey-Derivation: Argon2id\nArgon2-Memory: 64\nArgon2-Passes: 1\nArgon2-Parallelism: 1\nArgon2-Salt: 00\nPrivate-Lines: 1\nAAAA\nPrivate-MAC: 00\n",
    ),
    (
        Source::Putty,
        "REGEDIT4\n[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\a%20b]\n\"HostName\"=\"u@h\"\n\"PortNumber\"=dword:00000016\n\"ProxyMethod\"=dword:00000006\n\"ProxyHost\"=\"x\"\n",
    ),
    (Source::Dotenv, "export A=\"x\\n\\\"\" # c\nB='y\nz'\nC=d # e\nбез равно\n"),
    (
        Source::Csv,
        "host;port;kind;tags;expires;private_key;passphrase\n[::1]:5;6;server;a,b;2020-01-01;-----BEGIN PRIVATE KEY-----;x\n",
    ),
    (
        Source::Csv,
        "id,kind,group,title,username,password,url,notes,tags,host,port,expires,favorite,color,attrs,secrets,escaped\n1,server,a/b,t,u,'=p,l,n,g,h,1,2020-01-01,1,#fff,\"{\"\"jump\"\":\"\"1\"\"}\",\"{\"\"a\"\":\"\"b\"\"}\",password\n",
    ),
    (Source::Json, "{\"a\":{\"host\":\"h\",\"x\":{\"y\":[1,{\"z\":null}]}},\"b\":{\"tags\":[\"c\"]}}"),
    (
        Source::Json,
        "{\"arsenal_export\":{\"version\":1,\"kdf\":\"argon2id\",\"memory_kib\":64,\"iterations\":1,\"parallelism\":1,\"salt\":\"AAAAAAAAAAAAAAAAAAAAAA==\",\"cipher\":\"xchacha20-poly1305\",\"nonce\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"},\"data\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAA=\"}",
    ),
];

#[test]
fn rows_without_error_are_accepted_by_the_vault() {
    for (s, t) in TEXTS {
        if let Ok(p) = parse(*s, &input(t.as_bytes(), "f")) {
            assert_accepted(&p);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 1500, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn random_bytes(b in prop::collection::vec(any::<u8>(), 0..600)) {
        check(&b, "f", &Source::ALL);
    }

    #[test]
    fn random_text(
        t in "[\\[\\]{}<>:;,=\"'\\\\#&*!%$|@a-c0-3 \n\t\r\u{feff}é]{0,300}",
        name in "(f|a\\.yml|\\.env|config|x\\.csv)",
    ) {
        check(t.as_bytes(), &name, &Source::ALL);
    }

    #[test]
    fn mutated_text(
        n in 0..TEXTS.len(),
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>(), any::<u8>()), 0..12),
        cut in prop::option::weighted(0.2, any::<prop::sample::Index>()),
    ) {
        let (source, text) = TEXTS[n];
        check(&mutate(text.as_bytes(), &edits, cut), "f", &[source, Source::Auto]);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 400, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn mutated_containers(
        n in 0..3usize,
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>(), any::<u8>()), 1..6),
        near_start: bool,
        cut in prop::option::weighted(0.2, any::<prop::sample::Index>()),
    ) {
        let zip = small_1pux();
        let seeds: [&[u8]; 3] =
            [include_bytes!("fixtures/sample.kdb"), include_bytes!("fixtures/sample_kdbx3.bin"), &zip];
        // Портим заголовок отдельно: иначе почти все правки попадают в шифротекст.
        let split = if near_start { seeds[n].len().min(200) } else { seeds[n].len() };
        let mut b = mutate(&seeds[n][..split], &edits, None);
        b.extend_from_slice(&seeds[n][split..]);
        let b = mutate(&b, &[], cut);
        check(&b, "f", &[Source::Kdbx, Source::Onepassword1pux]);
    }

    #[test]
    fn random_ssh_dir(
        config in "(Host |Include |User |ProxyJump |IdentityFile |Match |[a-c*?!%~/.,\" \n=]{1,6}){0,30}",
        key in prop::collection::vec(any::<u8>(), 0..100),
    ) {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("config"), config).unwrap();
        let mut k = b"-----BEGIN OPENSSH PRIVATE KEY-----\n".to_vec();
        k.extend(key);
        std::fs::write(d.path().join("a"), k).unwrap();
        let _ = parse_ssh_dir(d.path(), Some("demo"));
    }
}

fn small_1pux() -> Vec<u8> {
    use std::io::Write;
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(vec![]));
    z.start_file("export.data", zip::write::SimpleFileOptions::default()).unwrap();
    z.write_all(br#"{"accounts":[{"vaults":[{"attrs":{"name":"v"},"items":[{"categoryUuid":"110","details":{"sections":[{"fields":[{"id":"url","value":{"string":"h:1"}}]}]},"overview":{"title":"t"}}]}]}]}"#).unwrap();
    z.finish().unwrap().into_inner()
}

/// Испорченный заголовок KDBX 4 с верной контрольной суммой: до keepass доходит больше полей.
#[test]
fn kdbx4_header_bytes() {
    use sha2::{Digest, Sha256};
    let s = sample();
    let ok = arsenal_io::export(arsenal_io::Format::Kdbx, &s.vault, &[s.token], Some("demo")).unwrap();
    let end = (12..ok.len() - 32).find(|n| Sha256::digest(&ok[..*n])[..] == ok[*n..*n + 32]).unwrap();
    for at in 12..end {
        for v in [0u8, 0xFF] {
            let mut b = ok.to_vec();
            b[at] = v;
            let sum = Sha256::digest(&b[..end]);
            b[end..end + 32].copy_from_slice(&sum);
            // Неверный пароль: до расшифровки не доходим, но весь заголовок разобран.
            let _ = parse(Source::Kdbx, &Input { bytes: &b, file_name: "", password: Some("no"), mapping: None });
        }
    }
}

/// Настоящие ключи во всех видах, чтобы порча доходила до глубоких слоёв разбора.
static KEYS: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| {
    use p256::{elliptic_curve::Generate, pkcs8::EncodePrivateKey};
    let s = sample();
    let text = |b: zeroize::Zeroizing<Vec<u8>>| String::from_utf8(b.to_vec()).unwrap();
    let ec = p256::SecretKey::generate();
    let ed = s.vault.secret(s.key, "private_key").unwrap();
    let open = parse_key(&ed, None).unwrap();
    vec![
        ed.to_string(),
        text(arsenal_io::export(arsenal_io::Format::Ppk, &s.vault, &[s.key], None).unwrap()),
        arsenal_core::sshkey::to_openssh(&open, Some("demo")).unwrap().to_string(),
        ec.to_sec1_pem(Default::default()).unwrap().to_string(),
        ec.to_pkcs8_pem(Default::default()).unwrap().to_string(),
        include_str!("fixtures/pkcs8_encrypted.pem").to_owned(),
        include_str!("fixtures/rsa_legacy_encrypted.pem").to_owned(),
    ]
});

#[test]
fn key_seeds_open() {
    for k in KEYS.iter() {
        parse_key(k, Some("demo")).unwrap();
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 1500, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn mutated_keys(
        n in 0..7usize,
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>(), any::<u8>()), 0..6),
        ascii: bool,
        cut in prop::option::weighted(0.1, any::<prop::sample::Index>()),
    ) {
        const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let edits: Vec<_> = edits
            .into_iter()
            .map(|(at, op, b)| if ascii { (at, 0, B64[usize::from(b) % 64]) } else { (at, op, b) })
            .collect();
        let bytes = mutate(KEYS[n].as_bytes(), &edits, cut);
        for phrase in [None, Some("demo")] {
            let _ = parse_key(&String::from_utf8_lossy(&bytes), phrase);
        }
    }
}
