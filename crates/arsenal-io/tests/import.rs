//! Импорт менеджеров паролей и общих форматов на небольших вымышленных файлах.

mod common;

use std::{collections::BTreeMap, io::Write};

use arsenal_core::{
    keepass::{Database, DatabaseKey, db::Value},
    model::Kind,
    sshkey::{self, KeyAlgorithm},
};
use arsenal_io::*;
use common::*;

fn with_password(source: Source, bytes: &[u8], password: &str) -> Result<Parsed> {
    parse(source, &Input { bytes, file_name: "file", password: Some(password), mapping: None })
}

fn kdbx(build: impl FnOnce(&mut Database)) -> Vec<u8> {
    let mut db = Database::new();
    build(&mut db);
    let mut out = vec![];
    db.save(&mut out, DatabaseKey::new().with_password("demo")).unwrap();
    out
}

#[test]
fn kdb_and_kdbx3() {
    let p = with_password(Source::Auto, include_bytes!("fixtures/sample.kdb"), "demo").unwrap();
    assert_eq!(p.source, Source::Kdbx);
    let i = by_title(&p, "mail");
    assert_eq!(i.group, ["Internet", "Почта"]);
    assert_eq!((secret(i, "Password"), i.patch.username.as_deref()), ("kdb-secret", Some("ivan")));
    assert!(matches!(with_password(Source::Kdbx, include_bytes!("fixtures/sample.kdb"), "no"), Err(Error::WrongPassword)));

    let p = with_password(Source::Auto, include_bytes!("fixtures/sample_kdbx3.bin"), "demo").unwrap();
    assert_eq!(secret(by_title(&p, "router"), "Password"), "kdbx3-secret");
    assert!(matches!(with_password(Source::Kdbx, include_bytes!("fixtures/sample_kdbx3.bin"), "no"), Err(Error::WrongPassword)));
}

#[test]
fn kdbx_from_other_programs() {
    let key = sshkey::generate(KeyAlgorithm::Ed25519, "kee").unwrap();
    let open = sshkey::to_openssh(&key, None).unwrap();
    let locked = sshkey::to_openssh(&key, Some("phrase")).unwrap();
    let fingerprint = sshkey::info(&key).unwrap().fingerprint;
    let file = kdbx(|db| {
        let mut root = db.root_mut();
        let mut g = root.add_group();
        g.name = "SSH".into();
        let mut e = g.add_entry();
        e.set_unprotected("Title", "agent key");
        e.set_protected("Password", "phrase");
        e.add_attachment("id_ed25519", Value::protected(locked.as_bytes().to_vec()));
        e.add_attachment("KeeAgent.settings", Value::unprotected(b"<EntrySettings/>".to_vec()));
        let mut e = g.add_entry();
        e.set_unprotected("Title", "server");
        e.set_unprotected("URL", "ssh://root@[2001:db8::1]:2200/");
        e.set_protected("Password", "login password");
        e.add_attachment("key", Value::protected(open.as_bytes().to_vec()));
        e.add_attachment("readme.txt", Value::unprotected(b"hi".to_vec()));
        let mut e = g.add_entry();
        e.set_unprotected("Title", "web login");
        e.set_unprotected("Custom", "открыто");
        e.set_protected("Custom secret", "закрыто");
        e.set_protected("UserName", "hidden user");
        e.set_protected("Notes", "protected note");
        e.tags = vec!["a".into(), "".into()];
        e.times.expires = Some(true);
        e.times.expiry = "2030-01-02T03:04:05".parse().unwrap();
        let mut bin = root.add_group();
        bin.name = "Корзина".into();
        let id = bin.id();
        bin.add_entry().set_unprotected("Title", "deleted");
        db.meta.recyclebin_enabled = Some(true);
        db.meta.recyclebin_uuid = Some(id.uuid());
    });
    let p = with_password(Source::Kdbx, &file, "demo").unwrap();
    assert!(p.items.iter().all(|i| i.error.is_none() && i.group == ["SSH"]));
    assert_eq!(p.items.len(), 4, "корзина не импортируется");

    let k = by_title(&p, "agent key");
    assert_eq!((k.kind, attr(k, "fingerprint"), secret(k, "Password")), (Kind::SshKey, fingerprint.as_str(), "phrase"));
    assert_eq!(secret(k, "private_key").trim(), locked.trim());
    assert!(k.attachments.is_empty());

    let s = by_title(&p, "server");
    assert_eq!((s.kind, attr(s, "host"), attr(s, "port")), (Kind::Server, "2001:db8::1", "2200"));
    assert_eq!((s.patch.username.as_deref(), secret(s, "Password")), (Some("root"), "login password"));
    assert_eq!(s.attachments.iter().map(|a| a.0.as_str()).collect::<Vec<_>>(), ["readme.txt"]);
    let linked = &p.items[s.key_ref.unwrap()];
    assert_eq!(linked.kind, Kind::SshKey);
    assert_eq!(secret(linked, "private_key").trim(), open.trim());

    let w = by_title(&p, "web login");
    assert_eq!((attr(w, "Custom"), secret(w, "Custom secret")), ("открыто", "закрыто"));
    // Защищённая заметка остаётся секретом.
    assert_eq!((secret(w, "Notes"), w.patch.notes.as_deref()), ("protected note", None));
    assert_eq!(w.patch.username.as_deref(), Some("hidden user"));
    assert_eq!(w.patch.tags.as_deref(), Some(&["a".to_owned()][..]));
    assert_eq!(w.patch.expires.unwrap().unwrap().to_rfc3339(), "2030-01-02T03:04:05+00:00");
    assert_accepted(&p);
}

#[test]
fn foreign_file_cannot_lower_approval_or_set_command() {
    let map: BTreeMap<String, String> =
        [("t", "title"), ("h", "host"), ("a", "attr.ai"), ("c", "attr.command")].map(|(a, b)| (a.into(), b.into())).into();
    let input = Input { bytes: b"t,h,a,c\nx,host,auto,calc.exe", file_name: "", password: None, mapping: Some(&map) };
    let p = parse(Source::Csv, &input).unwrap();
    assert_eq!((attr(&p.items[0], "ai"), attr(&p.items[0], "command")), ("", ""));
    assert_eq!(attr(&p.items[0], "imported_command"), "calc.exe");
}

const XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<KeePassFile><Meta><RecycleBinUUID>AAAAAAAAAAAAAAAAAAAACQ==</RecycleBinUUID>
<Binaries><Binary ID="0" Compressed="True">GZIP</Binary></Binaries></Meta>
<Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Name>db</Name>
<Group><UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID><Name>A &amp; B</Name>
<Entry><UUID>AAAAAAAAAAAAAAAAAAAAAw==</UUID><Tags>x;y</Tags>
<Times><Expires>True</Expires><ExpiryTime>2030-01-01T00:00:00Z</ExpiryTime></Times>
<String><Key>Title</Key><Value>one &lt;1&gt;</Value></String>
<String><Key>Password</Key><Value ProtectInMemory="True">a&amp;b&#33;</Value></String>
<String><Key>pin</Key><Value ProtectInMemory="True">42</Value></String>
<Binary><Key>f.txt</Key><Value Ref="0"/></Binary>
<History><Entry><String><Key>Title</Key><Value>old</Value></String></Entry></History>
</Entry></Group>
<Group><UUID>AAAAAAAAAAAAAAAAAAAACQ==</UUID><Name>Bin</Name><Entry><String><Key>Title</Key><Value>gone</Value></String></Entry></Group>
</Group></Root></KeePassFile>"#;

#[test]
fn keepass_xml() {
    let mut gz = flate2::write::GzEncoder::new(vec![], flate2::Compression::default());
    gz.write_all(b"hello world").unwrap();
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, gz.finish().unwrap());
    let xml = XML.replace("GZIP", &b64);
    let p = run(Source::Auto, &xml);
    assert_eq!(p.source, Source::KeepassXml);
    assert!(p.plaintext);
    assert_eq!(p.items.len(), 1);
    let i = &p.items[0];
    assert_eq!((title(i), secret(i, "Password"), secret(i, "pin")), ("one <1>", "a&b!", "42"));
    assert_eq!(i.group, ["A & B"]);
    assert_eq!((i.attachments[0].0.as_str(), &i.attachments[0].1[..]), ("f.txt", &b"hello world"[..]));
    assert!(i.error.is_none());
    for bad in [
        xml.replace("<?xml version=\"1.0\" encoding=\"utf-8\"?>", "<!DOCTYPE x [<!ENTITY a \"b\">]>"),
        "<KeePassFile>".repeat(1000),
        "<KeePassFile></Other>".into(),
        xml.replace("&amp; B", "&unknown; B"),
    ] {
        assert!(parse(Source::KeepassXml, &input(bad.as_bytes(), "a.xml")).is_err());
    }
}

#[test]
fn keepassxc_csv() {
    let p = run(
        Source::Auto,
        "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\
         \"Passwords/Work\",\"one\",\"u\",\"p,\"\"q\",\"https://x.example\",\"line1\nline2\",\"otpauth://totp/x?secret=A\",\"0\",\"\",\"\"\n\
         \"Passwords\",\"two\",\"\",\"\",\"\",\"\",\"\",\"0\",\"\",\"\"\n\
         \"Passwords\",\"broken\"\n",
    );
    assert_eq!(p.source, Source::KeepassCsv);
    let i = by_title(&p, "one");
    assert_eq!((secret(i, "Password"), secret(i, "otp")), ("p,\"q", "otpauth://totp/x?secret=A"));
    assert_eq!((i.group.clone(), i.patch.notes.as_deref()), (vec!["Work".to_owned()], Some("line1\nline2")));
    assert!(by_title(&p, "two").group.is_empty());
    assert_eq!(p.items.len(), 3);
    assert_eq!(p.items.iter().filter(|i| i.error.is_some()).count(), 1);
}

const BITWARDEN: &str = r#"{"encrypted":false,"folders":[],"items":[
 {"type":1,"name":"srv","login":{"username":"","uris":[{"uri":"ssh://root@10.0.0.1:2222"}],"password":"x"}},
 {"type":3,"name":"card","card":{"number":"4111","code":"123","brand":"Visa","cardholderName":"I"}},
 {"type":4,"name":"me","identity":{"firstName":"Ivan","passportNumber":"000"}},
 {"type":5,"name":"key","sshKey":{"privateKey":"@KEY@","publicKey":"","keyFingerprint":""}}]}"#;

#[test]
fn bitwarden_json() {
    let key = sshkey::generate(KeyAlgorithm::Ed25519, "").unwrap();
    let text = sshkey::to_openssh(&key, None).unwrap();
    let p = run(Source::Auto, &BITWARDEN.replace("@KEY@", &text.replace('\n', "\\n")));
    let s = by_title(&p, "srv");
    assert_eq!(
        (s.kind, attr(s, "host"), attr(s, "port"), s.patch.username.as_deref()),
        (Kind::Server, "10.0.0.1", "2222", Some("root"))
    );
    assert_eq!((secret(by_title(&p, "card"), "number"), attr(by_title(&p, "card"), "brand")), ("4111", "Visa"));
    assert_eq!(secret(by_title(&p, "me"), "passportNumber"), "000");
    let k = by_title(&p, "key");
    assert_eq!((k.kind, attr(k, "fingerprint")), (Kind::SshKey, sshkey::info(&key).unwrap().fingerprint.as_str()));
    assert_accepted(&p);
}

/// Файлы собраны независимо, на openssl и Python: fixtures/make_bitwarden.py.
#[test]
fn bitwarden_encrypted() {
    for file in [&include_bytes!("fixtures/bitwarden_pbkdf2.json")[..], include_bytes!("fixtures/bitwarden_argon2id.json")] {
        assert_eq!(detect(&input(file, "")), Some(Source::BitwardenJson));
        let p = with_password(Source::BitwardenJson, file, "correct horse").unwrap();
        assert!(!p.plaintext);
        assert_eq!(p.items.len(), 2);
        let i = by_title(&p, "Почта");
        assert_eq!((secret(i, "Password"), secret(i, "pin"), attr(i, "dept")), ("p@ss=1", "0000", "ops"));
        assert_eq!((attr(i, "url 2"), secret(i, "otp")), ("https://b.example.com", "JBSWY3DPEHPK3PXP"));
        assert_eq!(i.group, ["Work", "Servers"]);
        assert_eq!(secret(by_title(&p, "Secret note"), "Notes"), "text");
        assert!(matches!(with_password(Source::BitwardenJson, file, "wrong"), Err(Error::WrongPassword)));
        assert!(matches!(parse(Source::BitwardenJson, &input(file, "")), Err(Error::PasswordRequired)));

        let doc: serde_json::Value = serde_json::from_slice(file).unwrap();
        let change = |f: &str, v: serde_json::Value| {
            let mut d = doc.clone();
            d[f] = v;
            with_password(Source::BitwardenJson, &serde_json::to_vec(&d).unwrap(), "correct horse").err().unwrap()
        };
        // Подмена шифротекста замечается по HMAC.
        let data = doc["data"].as_str().unwrap();
        let flip = if data.as_bytes()[60] == b'A' { "B" } else { "A" };
        let e = change("data", format!("{}{flip}{}", &data[..60], &data[61..]).into());
        assert!(matches!(e, Error::WrongPassword | Error::Format(_)), "{e}");
        assert!(matches!(change("kdfIterations", 4_000_000_000u64.into()), Error::Unsupported(_)));
        assert!(matches!(change("kdfIterations", 0.into()), Error::Unsupported(_)));
        assert!(matches!(change("kdfType", 9.into()), Error::Unsupported(_)));
    }
    let account = br#"{"encrypted":true,"encKeyValidation_DO_NOT_EDIT":"2.a|b|c","items":[]}"#;
    let e = with_password(Source::Auto, account, "x").err().unwrap().to_string();
    assert!(e.contains("учётн"), "{e}");
}

#[test]
fn bitwarden_csv() {
    let p = run(
        Source::Auto,
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
         A/B,1,login,one,n,\"pin: 1\nk: v: w\",0,\"https://a.example,https://b.example\",u,p,T\n\
         ,,note,two,body,,0,,,,\n",
    );
    assert_eq!(p.source, Source::BitwardenCsv);
    let i = by_title(&p, "one");
    assert_eq!((secret(i, "pin"), secret(i, "k"), attr(i, "url 2")), ("1", "v: w", "https://b.example"));
    assert_eq!((i.patch.favorite, i.group.len()), (Some(true), 2));
    let n = by_title(&p, "two");
    assert_eq!((n.kind, secret(n, "Notes")), (Kind::Note, "body"));
}

fn pux(data: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(vec![]));
    let o = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for (n, d) in [("export.attributes", &b"{}"[..]), ("export.data", data.as_bytes())].iter().chain(files) {
        z.start_file(*n, o).unwrap();
        z.write_all(d).unwrap();
    }
    z.finish().unwrap().into_inner()
}

#[test]
fn onepassword_1pux() {
    let key = sshkey::generate(KeyAlgorithm::Ed25519, "").unwrap();
    let text = sshkey::to_openssh(&key, None).unwrap().replace('\n', "\\n");
    let data = r#"{"accounts":[{"attrs":{},"vaults":[{"attrs":{"name":"Personal"},"items":[
      {"uuid":"a","favIndex":1,"state":"active","categoryUuid":"001","details":{"loginFields":[
         {"value":"ivan","designation":"username"},{"value":"pw","designation":"password"}],"notesPlain":"n",
         "sections":[{"fields":[{"title":"otp","id":"t","value":{"totp":"otpauth://x"}},{"title":"pin","id":"p","value":{"concealed":"1"}},
           {"title":"mail","id":"m","value":{"email":{"email_address":"a@b.c","provider":null}}},{"title":"d","id":"d","value":{"file":{"fileName":"a.txt","documentId":"doc1"}}}]}]},
         "overview":{"title":"login","url":"https://x.example","urls":[{"url":"https://x.example"},{"url":"https://y.example"}],"tags":["t1"]}},
      {"state":"archived","categoryUuid":"110","details":{"loginFields":[],"sections":[{"fields":[
         {"title":"URL","id":"url","value":{"string":"10.1.1.1"}},{"title":"username","id":"username","value":{"string":"root"}},{"title":"password","id":"password","value":{"concealed":"spw"}}]}]},"overview":{"title":"server"}},
      {"categoryUuid":"112","details":{"sections":[{"fields":[{"title":"credential","id":"credential","value":{"concealed":"tok"}}]}]},"overview":{"title":"api"}},
      {"categoryUuid":"114","details":{"sections":[{"fields":[{"title":"private key","id":"private_key","value":{"sshKey":{"privateKey":"@KEY@","metadata":{}}}}]}]},"overview":{"title":"ssh"}},
      {"categoryUuid":"006","details":{"documentAttributes":{"fileName":"missing","documentId":"none"}},"overview":{"title":"doc"}}
      ]}]}]}"#
        .replace("@KEY@", &text);
    let file = pux(&data, &[("files/doc1__a.txt", b"attached")]);
    let p = parse(Source::Auto, &input(&file, "x.1pux")).unwrap();
    assert_eq!(p.source, Source::Onepassword1pux);
    let i = by_title(&p, "login");
    assert_eq!((secret(i, "Password"), secret(i, "otp"), secret(i, "pin"), attr(i, "mail")), ("pw", "otpauth://x", "1", "a@b.c"));
    assert_eq!((attr(i, "url 2"), i.error.as_deref()), ("https://y.example", None));
    assert_eq!(&i.attachments[0].1[..], b"attached");
    let s = by_title(&p, "server");
    assert_eq!(
        (s.kind, attr(s, "host"), s.patch.username.as_deref(), secret(s, "Password")),
        (Kind::Server, "10.1.1.1", Some("root"), "spw")
    );
    assert_eq!((by_title(&p, "api").kind, secret(by_title(&p, "api"), "value")), (Kind::Token, "tok"));
    assert_eq!(attr(by_title(&p, "ssh"), "fingerprint"), sshkey::info(&key).unwrap().fingerprint);
    assert!(by_title(&p, "doc").error.is_some());
    assert_accepted(&p);
}

#[test]
fn onepassword_zip_bomb() {
    let file = pux(&format!("{{\"accounts\":[],\"x\":\"{}\"}}", "a".repeat(80 << 20)), &[]);
    assert!(file.len() < 1 << 20);
    assert!(matches!(parse(Source::Onepassword1pux, &input(&file, "")), Err(Error::TooLarge(_))));
}

#[test]
fn onepassword_lastpass_browser_csv() {
    let p = run(
        Source::Auto,
        "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\na,https://x,u,p,otpauth://x,true,false,t1;t2,n\n",
    );
    assert_eq!(p.source, Source::OnepasswordCsv);
    let i = &p.items[0];
    assert_eq!((secret(i, "Password"), secret(i, "otp")), ("p", "otpauth://x"));
    assert_eq!(i.patch.tags.as_ref().unwrap().len(), 2);

    let key = sshkey::generate(KeyAlgorithm::Ed25519, "").unwrap();
    let text = sshkey::to_openssh(&key, None).unwrap();
    let p = run(
        Source::Auto,
        &format!(
            "url,username,password,totp,extra,name,grouping,fav\n\
             https://x,u,p,,note,site,Work\\Sub,1\n\
             http://sn,,,,\"NoteType:Server\nLanguage:en-US\nHostname:srv.example\nUsername:root\nPassword:pw\nNotes:a: b\nPassword:not this\",srv,,0\n\
             http://sn,,,,\"NoteType:SSH Key\nPassphrase:\nPrivate Key:{text}Public Key:x\nNotes:\",key,,0\n\
             http://sn,,,,free text,memo,,0\n",
            text = *text,
        ),
    );
    assert_eq!(p.source, Source::LastpassCsv);
    assert_eq!((by_title(&p, "site").group.len(), by_title(&p, "site").patch.favorite), (2, Some(true)));
    let s = by_title(&p, "srv");
    assert_eq!((s.kind, attr(s, "host"), secret(s, "Password")), (Kind::Server, "srv.example", "pw"));
    assert_eq!(attr(by_title(&p, "key"), "fingerprint"), sshkey::info(&key).unwrap().fingerprint);
    assert_eq!(secret(by_title(&p, "memo"), "Notes"), "free text");

    let p = run(Source::Auto, "name,url,username,password,note\n,https://shop.example/login,u,p,\n");
    assert_eq!((p.source, title(&p.items[0])), (Source::BrowserCsv, "shop.example"));
    let p = run(
        Source::Auto,
        "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\
         \"https://f.example\",\"u\",\"p\",,\"\",\"{1}\",\"1\",\"1\",\"1\"\n",
    );
    assert_eq!((p.source, secret(&p.items[0], "Password")), (Source::BrowserCsv, "p"));
}

#[test]
fn generic_csv_and_json() {
    let p = run(Source::Auto, "\u{feff}Название;Логин;Пароль;Хост;Мой столбец\nсервер;root;pw;[::1]:2022;тайна\n");
    assert_eq!(p.source, Source::Csv);
    assert_eq!(p.columns.as_ref().unwrap().len(), 5);
    let i = &p.items[0];
    assert_eq!((i.kind, attr(i, "host"), attr(i, "port")), (Kind::Server, "::1", "2022"));
    assert_eq!(secret(i, "Мой столбец"), "тайна", "неизвестный столбец считается секретом");

    // UTF-16 из Excel.
    let wide: Vec<u8> =
        [0xFF, 0xFE].into_iter().chain("a\tpassword\nимя\tx\n".encode_utf16().flat_map(u16::to_le_bytes)).collect();
    let p = parse(Source::Csv, &input(&wide, "")).unwrap();
    assert_eq!(secret(&p.items[0], "Password"), "x");

    let csv = "a,b,c\nT,S,X\n";
    let with_map = |m: &[(&str, &str)]| {
        let m: BTreeMap<String, String> = m.iter().map(|(a, b)| ((*a).into(), (*b).into())).collect();
        parse(Source::Csv, &Input { bytes: csv.as_bytes(), file_name: "", password: None, mapping: Some(&m) })
    };
    for m in [[("a", "title"), ("b", "secret.api"), ("c", "")], [("title", "a"), ("secret.api", "b"), ("c", "")]] {
        let p = with_map(&m).unwrap();
        assert_eq!((title(&p.items[0]), secret(&p.items[0], "api"), p.items[0].patch.secrets.len()), ("T", "S", 1));
    }
    assert!(with_map(&[("a", "nonsense")]).is_err());

    let p = run(
        Source::Json,
        r#"{"items":[{"name":"one","login":{"username":"u","password":"p"},"port":"22","tags":["a","b"]}, 5]}"#,
    );
    let i = by_title(&p, "one");
    assert_eq!((i.patch.username.as_deref(), secret(i, "Password")), (Some("u"), "p"));
    assert_eq!(i.patch.tags.as_ref().unwrap().len(), 2);
    assert!(p.items[1].error.is_some());
}

#[test]
fn hostile_kdbx_header() {
    let ok = kdbx(|_| {});
    assert!(with_password(Source::Kdbx, &ok, "demo").is_ok());
    // Параметры KDF лежат в словаре: тип, длина имени, имя, длина значения 8, значение.
    for name in *b"MI" {
        let needle = [5u8, 1, 0, 0, 0, name, 8, 0, 0, 0];
        let at = ok.windows(needle.len()).position(|w| w == needle).unwrap() + needle.len();
        let mut bad = ok.clone();
        bad[at..at + 8].copy_from_slice(&(1u64 << 40).to_le_bytes());
        assert!(matches!(with_password(Source::Kdbx, &bad, "demo"), Err(Error::Unsupported(_))));
    }
    for n in 0..ok.len().min(400) {
        assert!(with_password(Source::Kdbx, &ok[..n], "demo").is_err());
    }
    let mut old = include_bytes!("fixtures/sample.kdb").to_vec();
    old[120..124].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(with_password(Source::Kdbx, &old, "demo"), Err(Error::Unsupported(_))));
}

#[test]
fn duplicates() {
    let mut s = sample();
    let ix = DuplicateIndex::new(&s.vault.entries(), vault_fingerprints(&s.vault));
    let find = |source, text: &str| ix.find(&run(source, text).items[0]);
    assert_eq!(find(Source::SshDir, "Host a\n HostName BASTION.example.com\n Port 2222\n User jump\n"), Some(s.bastion));
    assert_eq!(find(Source::SshDir, "Host a\n HostName bastion.example.com\n User jump\n"), None);
    assert_eq!(find(Source::SshDir, "Host a\n HostName bastion.example.com\n Port 2222\n User other\n"), None);
    let csv = "name,url,username,password\nm,https://MAIL.example.com/login?x=1&y=2,ivan@example.com,zzz\n";
    assert_eq!(find(Source::BrowserCsv, csv), Some(s.mail));
    assert_eq!(find(Source::BrowserCsv, "name,url,username,password\nm,,,zzz\n"), None);
    let key = s.vault.secret(s.key, "private_key").unwrap();
    assert_eq!(find(Source::SshDir, &key), Some(s.key));
    s.vault.trash_entry(s.key).unwrap();
    let ix = DuplicateIndex::new(&s.vault.entries(), vault_fingerprints(&s.vault));
    assert_eq!(ix.find(&run(Source::SshDir, &key).items[0]), None, "корзина не считается");
}

#[test]
fn errors_do_not_leak_content() {
    let marker = "S3CRET-MARKER";
    let texts = [
        format!("{{\"encrypted\":false,\"items\":\"{marker}\""),
        format!("<KeePassFile><{marker}>"),
        format!("a,b\n\"{marker}"),
        marker.to_owned(),
        format!("{marker}: [{marker}"),
        format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{marker}\n-----END OPENSSH PRIVATE KEY-----"),
        format!("PuTTY-User-Key-File-3: ssh-ed25519\n{marker}: x\n"),
        format!("A='{marker}\nB C={marker}\n"),
        format!("host ansible_password='{marker}\n"),
    ];
    for s in Source::ALL {
        for t in &texts {
            match with_password(s, t.as_bytes(), marker) {
                Err(e) => assert!(!format!("{e} {e:?}").contains(marker), "{}", s.as_str()),
                Ok(p) => {
                    for e in p.items.iter().filter_map(|i| i.error.as_ref()) {
                        assert!(!e.contains(marker), "{}", s.as_str());
                    }
                }
            }
        }
    }
}
