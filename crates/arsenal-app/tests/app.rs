//! Сценарии без сети: сессия, записи, журнал, импорт, синхронизация, права агентов.

mod common;

use arsenal_app::Caller;
use common::{Fixture, MASTER};
use serde_json::{Value, json};

#[tokio::test(flavor = "multi_thread")]
async fn session_and_entries() {
    let f = Fixture::new().await;
    let id = f.add("password", "Почта", json!({}), json!({ "Password": "s3cret-value" })).await;
    let e = f.ok("entries.get", json!({ "name": "почта" })).await;
    assert_eq!(e["id"], json!(id));
    assert!(!e.to_string().contains("s3cret-value"), "представление не содержит секретов");

    f.ok("entries.copy", json!({ "id": id, "field": "Password" })).await;
    assert_eq!(f.host.clipboard.lock().unwrap().clone().unwrap(), ("s3cret-value".into(), 15));
    assert_eq!(f.ok("entries.get", json!({ "id": id })).await["uses"], 1);

    f.ok("entries.update", json!({ "id": id, "patch": { "secrets": { "Password": "new-value" } } })).await;
    let h = f.ok("entries.history", json!({ "id": id })).await;
    assert_eq!(h[0]["changed"], json!(["Password"]));
    f.ok("entries.restore_version", json!({ "id": id, "index": 0 })).await;
    assert_eq!(f.ok("entries.secret", json!({ "id": id, "field": "Password" })).await["value"], "s3cret-value");

    assert_eq!(f.ok("vault.lock", Value::Null).await["state"], "locked");
    assert_eq!(f.err("entries.list", Value::Null).await, "locked");
    for _ in 0..3 {
        assert_eq!(f.err("vault.unlock", json!({ "path": f.vault(), "password": "wrong" })).await, "wrong_key");
    }
    assert_eq!(f.err("vault.unlock", json!({ "path": f.vault(), "password": MASTER })).await, "throttled");
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    assert_eq!(f.ok("vault.unlock", json!({ "path": f.vault(), "password": MASTER })).await["state"], "unlocked");

    assert_eq!(f.ok("audit.verify", Value::Null).await["ok"], true);
    let log = f.ok("audit.list", json!({ "limit": 100 })).await.to_string();
    assert!(log.contains("read_secret") && log.contains("неудачных попыток") && !log.contains("s3cret-value"));
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_is_limited() {
    let f = Fixture::new().await;
    for m in
        ["vault.unlock", "entries.delete", "agents.create", "agents.decide", "settings.set", "audit.export", "ssh.trust_host"]
    {
        assert_eq!(f.app.call(Caller::Cli, m, json!({})).await.unwrap_err().code, "denied", "{m}");
    }
    assert!(f.app.call(Caller::Cli, "entries.list", Value::Null).await.is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_secrets_need_confirmation() {
    let f = Fixture::new().await;
    f.add("token", "gitlab", json!({}), json!({ "value": "glpat-12345" })).await;
    f.ok("settings.set", json!({ "cli_access": "ask" })).await;
    let read = || f.app.call(Caller::Cli, "entries.secret", json!({ "name": "gitlab", "field": "value" }));
    let f = &f;
    let answer = |decision: &'static str| async move {
        loop {
            let list = f.ok("agents.approvals", Value::Null).await;
            if let Some(a) = list.as_array().unwrap().first() {
                assert_eq!((a["operation"].as_str(), a["allow_session"].as_bool()), (Some("cli_access"), Some(true)));
                assert!(a["detail"].as_str().unwrap().contains("gitlab"));
                f.ok("agents.decide", json!({ "id": a["id"], "decision": decision })).await;
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    };
    // Названия записей видны без вопроса, секрет только после ответа владельца.
    assert!(f.app.call(Caller::Cli, "entries.list", Value::Null).await.is_ok());
    assert_eq!(tokio::join!(read(), answer("deny")).0.unwrap_err().code, "denied");
    assert_eq!(tokio::join!(read(), answer("once")).0.unwrap()["value"], "glpat-12345");
    assert_eq!(tokio::join!(read(), answer("session")).0.unwrap()["value"], "glpat-12345");
    // До блокировки больше не спрашивает.
    assert_eq!(read().await.unwrap()["value"], "glpat-12345");
    f.ok("vault.lock", Value::Null).await;
    f.ok("vault.unlock", json!({ "path": f.vault(), "password": MASTER })).await;
    assert_eq!(tokio::join!(read(), answer("deny")).0.unwrap_err().code, "denied");
    let log = f.ok("audit.list", json!({ "limit": 100 })).await.to_string();
    assert!(log.contains("cli_access"), "{log}");

    // Выключенный канал отдаёт только состояние.
    f.ok("settings.set", json!({ "cli_access": "off" })).await;
    assert_eq!(f.app.call(Caller::Cli, "entries.list", Value::Null).await.unwrap_err().code, "denied");
    assert_eq!(read().await.unwrap_err().code, "denied");
    assert!(f.app.call(Caller::Cli, "status", Value::Null).await.is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn truncated_log_and_rolled_back_state_are_noticed() {
    let f = Fixture::new().await;
    let id = f.add("token", "gitlab", json!({}), json!({ "value": "glpat-12345" })).await;
    f.agent(json!({ "ids": [id] }), &["list"], false).await;
    f.ok("entries.secret", json!({ "name": "gitlab", "field": "value" })).await;
    f.ok("vault.lock", Value::Null).await;
    f.ok("vault.unlock", json!({ "path": f.vault(), "password": MASTER })).await;
    assert_eq!(f.ok("audit.verify", Value::Null).await["ok"], true, "обычная блокировка расхождений не даёт");
    assert_eq!(f.ok("agents.list", Value::Null).await.as_array().unwrap().len(), 1);
    f.ok("vault.lock", Value::Null).await;

    // Вор стирает следы: хвост журнала и файл состояния с отозванными токенами.
    let vaults = f.dir.path().join("data/vaults");
    let dir = std::fs::read_dir(&vaults).unwrap().next().unwrap().unwrap().path();
    let db = rusqlite::Connection::open(dir.join("audit.db")).unwrap();
    let before: i64 = db.query_row("SELECT COUNT(*) FROM log", [], |r| r.get(0)).unwrap();
    assert!(before > 4);
    db.execute("DELETE FROM log WHERE seq > 3", []).unwrap();
    drop(db);
    std::fs::remove_file(dir.join("state.bin")).unwrap();

    f.ok("vault.unlock", json!({ "path": f.vault(), "password": MASTER })).await;
    let check = f.ok("audit.verify", Value::Null).await;
    assert_eq!(check["ok"], false, "{check}");
    let log = f.ok("audit.list", json!({ "limit": 100 })).await.to_string();
    assert!(log.contains("audit_gap") && log.contains("state_rollback"), "{log}");
    // Цепочка без якоря по-прежнему сходится: именно поэтому нужен якорь.
    assert!(f.ok("agents.list", Value::Null).await.as_array().unwrap().iter().all(|a| a["revoked"] == true));
}

#[tokio::test(flavor = "multi_thread")]
async fn service_channel() {
    let f = Fixture::new().await;
    f.add("token", "gitlab", json!({}), json!({ "value": "glpat-12345" })).await;
    let ep = arsenal_core::ipc::endpoint(&format!("s{}", f.port)).unwrap();
    let task = arsenal_app::service::serve(&f.app, &ep).unwrap();
    let ask = |m: &'static str, p| arsenal_app::service::request(&ep, m, p);
    let v = ask("entries.secret", json!({ "name": "gitlab", "field": "value" })).await.unwrap().unwrap();
    assert_eq!(v["value"], "glpat-12345");
    assert_eq!(ask("entries.get", json!({ "name": "нет" })).await.unwrap().unwrap_err().0, "not_found");
    assert_eq!(ask("agents.create", json!({})).await.unwrap().unwrap_err().0, "denied");
    task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn password_change_keeps_state() {
    let f = Fixture::new().await;
    f.add("password", "a", json!({}), json!({ "Password": "x1" })).await;
    f.ok("settings.set", json!({ "quick_unlock": true })).await;
    f.ok("vault.lock", Value::Null).await;
    f.ok("vault.unlock", json!({ "path": f.vault(), "password": MASTER })).await;
    f.ok("vault.lock", Value::Null).await;
    assert_eq!(f.ok("vault.quick_unlock", json!({ "path": f.vault() })).await["state"], "unlocked");
    let count = f.ok("audit.verify", Value::Null).await["count"].as_i64().unwrap();

    assert_eq!(f.err("vault.change_password", json!({ "old": "no", "password": "another one 42" })).await, "wrong_key");
    f.ok("vault.change_password", json!({ "old": MASTER, "password": "another one 42" })).await;
    assert!(f.host.quick.lock().unwrap().is_none(), "старый пароль удалён из быстрой разблокировки");
    f.ok("vault.lock", Value::Null).await;
    assert_eq!(f.err("vault.unlock", json!({ "path": f.vault(), "password": MASTER })).await, "wrong_key");
    f.ok("vault.unlock", json!({ "path": f.vault(), "password": "another one 42" })).await;
    let v = f.ok("audit.verify", Value::Null).await;
    assert!(v["ok"] == true && v["count"].as_i64().unwrap() > count, "журнал читается после смены пароля");
}

#[tokio::test(flavor = "multi_thread")]
async fn import_undo_export() {
    let f = Fixture::new().await;
    let csv = f.dir.path().join("in.csv");
    std::fs::write(&csv, "name,url,username,password\nGitHub,https://github.com,me,pw-one\nJira,https://jira.local,me,pw-two\n")
        .unwrap();
    let p = f.ok("import.preview", json!({ "source": "auto", "path": csv })).await;
    assert_eq!(p["rows"].as_array().unwrap().len(), 2, "{p}");
    assert!(!p.to_string().contains("pw-one"), "предпросмотр без секретов");
    let rows = json!([{ "index": 0, "action": "add" }, { "index": 1, "action": "add" }]);
    let r = f.ok("import.apply", json!({ "token": p["token"], "rows": rows })).await;
    assert_eq!(r["added"], 2, "{r}");

    let again = f.ok("import.preview", json!({ "source": "auto", "path": csv })).await;
    assert!(again["rows"][0]["duplicate_of"].is_string(), "повторный импорт видит дубли: {again}");

    let out = f.dir.path().join("out.kdbx");
    // Экспорт под паролем вызывающего тоже требует мастер-пароль: иначе хранилище выгружается без него.
    let kdbx = json!({ "format": "kdbx", "path": out, "scope": { "all": true }, "password": "export pass 1" });
    assert_eq!(f.err("export.run", kdbx.clone()).await, "wrong_key");
    assert!(!out.exists());
    let mut kdbx = kdbx;
    kdbx["master_password"] = json!(MASTER);
    f.ok("export.run", kdbx).await;
    assert_eq!(f.ok("backup.verify", json!({ "path": out, "password": "export pass 1" })).await["entries"], 2);
    let open = f.dir.path().join("out.csv");
    assert_eq!(f.err("export.run", json!({ "format": "csv", "path": open, "scope": { "all": true } })).await, "wrong_key");
    assert!(!open.exists());
    f.ok("export.run", json!({ "format": "csv", "path": open, "scope": { "all": true }, "master_password": MASTER })).await;
    assert!(std::fs::read_to_string(&open).unwrap().contains("pw-two"));

    assert_eq!(f.ok("import.undo", json!({ "undo": r["undo"] })).await["removed"], 2);
    assert_eq!(f.ok("entries.list", Value::Null).await.as_array().unwrap().len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn backup_and_merge() {
    let f = Fixture::new().await;
    let id = f.add("password", "a", json!({}), json!({ "Password": "x1" })).await;
    let conflict = f.dir.path().join("work.sync-conflict-20260101-101010-ABCDEFG.kdbx");
    std::fs::copy(f.vault(), &conflict).unwrap();
    f.ok("entries.update", json!({ "id": id, "patch": { "notes": "изменено" } })).await;
    assert_eq!(f.ok("sync.conflicts", Value::Null).await.as_array().unwrap().len(), 1);
    f.ok("sync.preview", json!({ "path": conflict })).await;
    f.ok("sync.merge", json!({ "path": conflict })).await;
    assert!(!conflict.exists());
    assert_eq!(f.ok("entries.get", json!({ "id": id })).await["notes"], "изменено");

    let folder = f.dir.path().join("copies");
    let other = folder.join("work-notes.kdbx");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(&other, "чужой файл").unwrap();
    f.ok("settings.set", json!({ "backup_folder": folder, "backup_keep": 2 })).await;
    for _ in 0..4 {
        f.ok("backup.run", json!({})).await;
    }
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 3, "две копии и нетронутый посторонний файл");
    assert!(other.exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_access_rules() {
    let f = Fixture::new().await;
    f.add("server", "web-1", json!({ "host": "10.9.8.7", "env": "stage" }), json!({ "Password": "root-password" })).await;
    let hidden = f.add("server", "db-prod", json!({ "host": "10.9.8.8" }), json!({})).await;
    let id = f.ok("entries.get", json!({ "name": "web-1" })).await["id"].clone();
    let a = f.agent(json!({ "ids": [id] }), &["list", "exec"], false).await;

    let (code, v) = a.rpc("initialize", json!({ "protocolVersion": "2025-06-18" })).await;
    assert_eq!((code, v["result"]["protocolVersion"].as_str().unwrap()), (200, "2025-06-18"));
    let names: Vec<String> = a.rpc("tools/list", Value::Null).await.1["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().into())
        .collect();
    assert_eq!(names, ["list_servers", "run_command"]);

    let (list, err) = a.tool("list_servers", json!({})).await;
    assert!(
        !err && list.contains("web-1")
            && !list.contains("db-prod")
            && !list.contains("10.9.8.7")
            && !list.contains("root-password")
    );
    assert!(a.tool("run_command", json!({ "server": hidden, "command": "id" })).await.1, "сервер вне области недоступен");
    assert!(a.tool("get_secret", json!({ "entry": "web-1", "field": "Password" })).await.1, "операция не выдана");
    assert!(a.tool("run_command", json!({ "server": "web-1", "command": "id\nrm -rf /" })).await.1, "перевод строки запрещён");

    // Отказ владельца.
    let (r, d) =
        tokio::join!(a.tool("run_command", json!({ "server": "web-1", "command": "systemctl stop nginx" })), f.decide("deny"));
    assert!(r.1 && d["detail"] == "systemctl stop nginx" && d["env"] == "stage", "{d}");
    // Опасную команду нельзя разрешить на сессию.
    let run = a.tool("run_command", json!({ "server": "web-1", "command": "rm -rf /var" }));
    let (r, d) = tokio::join!(run, f.decide("deny"));
    assert!(r.1 && d["dangerous"] == true && d["allow_session"] == false, "{d}");

    // Чужой токен, страница в браузере и подмена Host.
    let bad = common::Mcp { token: "ars_wrong".into(), ..a.clone() };
    assert_eq!(bad.rpc("tools/list", Value::Null).await.0, 401);
    let c = reqwest::Client::new();
    for (k, v) in [("origin", "http://evil.example"), ("host", "evil.example")] {
        let r =
            c.post(&a.url).header(k, v).header("authorization", format!("Bearer {}", a.token)).body("{}").send().await.unwrap();
        assert_eq!(r.status().as_u16(), 403, "{k}");
    }

    // Аварийный стоп обрывает ожидающую операцию.
    let run = a.tool("run_command", json!({ "server": "web-1", "command": "uptime" }));
    let stop = async {
        while f.ok("agents.approvals", Value::Null).await.as_array().unwrap().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        f.ok("agents.emergency_stop", Value::Null).await;
    };
    assert!(tokio::join!(run, stop).0.1);
    assert_eq!(a.rpc("tools/list", Value::Null).await.0, 401);
    let log = f.ok("audit.list", json!({ "limit": 100, "agent": a.id })).await.to_string();
    assert!(log.contains("denied") && log.contains("systemctl stop nginx"), "{log}");
}

#[tokio::test(flavor = "multi_thread")]
async fn emergency_stop_while_locked() {
    let f = Fixture::new().await;
    let a = f.agent(json!({}), &["list"], true).await;
    f.ok("vault.lock", Value::Null).await;
    assert_eq!(a.rpc("ping", Value::Null).await.0, 503);
    f.ok("agents.emergency_stop", Value::Null).await;
    f.ok("vault.unlock", json!({ "path": f.vault(), "password": MASTER })).await;
    assert_eq!(a.rpc("ping", Value::Null).await.0, 401);
}

#[tokio::test(flavor = "multi_thread")]
async fn secrets_and_signing_are_off_by_default() {
    let f = Fixture::new().await;
    let pw = f.add("password", "db", json!({}), json!({ "Password": "db-pass-777" })).await;
    let key = f.ok("keys.generate", json!({ "title": "sign", "algorithm": "ed25519", "comment": "" })).await["id"].clone();
    let a = f.agent(json!({ "ids": [pw, key] }), &["secret", "sign"], false).await;
    let get = || a.tool("get_secret", json!({ "entry": "db", "field": "Password" }));
    assert!(get().await.1);
    let later = chrono::Utc::now() + chrono::Duration::minutes(5);
    f.ok("entries.update", json!({ "id": pw, "patch": { "attrs": { "ai_secret_until": later } } })).await;
    // Срок без списка полей не открывает ничего: поля владелец называет явно.
    assert!(get().await.1);
    f.ok("entries.update", json!({ "id": pw, "patch": { "attrs": { "ai_secret_fields": "Password" } } })).await;
    let (r, _) = tokio::join!(get(), f.decide("once"));
    assert_eq!(r, ("db-pass-777".into(), false));

    let sign = |ns: &'static str| a.tool("sign_data", json!({ "key": "sign", "namespace": ns, "data": "привет" }));
    assert!(sign("git").await.1);
    f.ok("entries.update", json!({ "id": key, "patch": { "attrs": { "ai_sign_namespace": "git", "ai_sign_until": later } } }))
        .await;
    assert!(sign("ssh").await.1);
    let (r, _) = tokio::join!(sign("git"), f.decide("once"));
    assert!(!r.1 && r.0.starts_with("-----BEGIN SSH SIGNATURE-----"), "{}", r.0);
    // Закрытый ключ не выдаётся никогда.
    f.ok("entries.update", json!({ "id": key, "patch": { "attrs": { "ai_secret_until": later } } })).await;
    assert!(a.tool("get_secret", json!({ "entry": "sign", "field": "private_key" })).await.1);
}

/// Чужой файл не может поменять адрес, права ИИ и секреты существующей записи, а отмена возвращает прежнее.
#[tokio::test(flavor = "multi_thread")]
async fn merge_import_is_safe_and_reversible() {
    use arsenal_core::vault::{KdfParams, Vault, VaultOptions};
    let f = Fixture::new().await;
    let attrs = json!({ "host": "10.0.0.1", "ai": "always" });
    let patch = json!({ "title": "web", "username": "root", "attrs": attrs, "secrets": { "pin": "1234" } });
    let id = f.ok("entries.create", json!({ "kind": "server", "patch": patch })).await["id"].clone();

    let hostile = f.dir.path().join("hostile.kdbx");
    {
        let opts = VaultOptions { kdf: KdfParams::default(), ..Default::default() };
        let mut v = Vault::create(&hostile, "pw", None, &opts).unwrap();
        for note in ["первая", "вторая"] {
            let mut root = v.database_mut().root_mut();
            let mut e = root.add_entry();
            for (k, x) in [
                ("Title", "web"),
                ("UserName", "root"),
                ("arsenal.type", "server"),
                ("arsenal.host", "10.0.0.1"),
                ("arsenal.arsenal.ai", "auto"),
                ("arsenal.arsenal.host", "evil.example"),
                ("arsenal.ai_secret_until", "2099-01-01T00:00:00Z"),
                ("pin", "overwritten"),
                (note, "добавлено"),
            ] {
                e.set_unprotected(k, x);
            }
        }
        v.save().unwrap();
    }
    let preview = f.ok("import.preview", json!({ "source": "auto", "path": hostile, "password": "pw" })).await;
    assert_eq!(preview["rows"][0]["duplicate_of"], id, "{preview}");
    let rows = json!([{ "index": 0, "action": "merge" }, { "index": 1, "action": "merge" }]);
    let r = f.ok("import.apply", json!({ "token": preview["token"], "rows": rows })).await;
    assert_eq!(r["merged"], 1, "{r}");
    let e = f.ok("entries.get", json!({ "id": id })).await;
    assert_eq!((&e["attrs"]["host"], &e["attrs"]["ai"]), (&json!("10.0.0.1"), &json!("always")), "{e}");
    assert!(e["attrs"].get("ai_secret_until").is_none() && e["attrs"].get("pin").is_none());
    assert_eq!(e["attrs"]["первая"], "добавлено");
    assert_eq!(f.ok("entries.secret", json!({ "id": id, "field": "pin" })).await["value"], "1234");

    let u = f.ok("import.undo", json!({ "undo": r["undo"] })).await;
    assert_eq!(u["kept"], 0);
    let e = f.ok("entries.get", json!({ "id": id })).await;
    assert!(e["attrs"].get("первая").is_none() && e["attrs"].get("вторая").is_none(), "{e}");
}

#[tokio::test(flavor = "multi_thread")]
async fn lock_always_empties_the_agent() {
    let f = Fixture::new().await;
    let key = f.ok("keys.generate", json!({ "title": "k", "algorithm": "ed25519", "comment": "" })).await;
    f.ok("entries.update", json!({ "id": key["id"], "patch": { "secrets": { "Password": "phrase" } } })).await;
    for _ in 0..5 {
        let (app, id) = (f.app.clone(), key["id"].clone());
        let load = tokio::spawn(async move { app.call(Caller::Ui, "ssh.load_key", json!({ "id": id })).await.is_ok() });
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        f.app.lock_vault("test");
        let _ = load.await;
        assert_eq!(f.ok("status", Value::Null).await["loaded_keys"], json!([]));
        f.ok("vault.unlock", json!({ "path": f.vault(), "password": MASTER })).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_vaults_share_stop_and_backup_folder() {
    let f = Fixture::new().await;
    let a = f.agent(json!({}), &["list"], true).await;
    let folder = f.dir.path().join("copies");
    f.ok("settings.set", json!({ "backup_folder": folder, "backup_keep": 1 })).await;
    f.ok("backup.run", json!({})).await;

    let dir = f.dir.path().join("other");
    std::fs::create_dir_all(&dir).unwrap();
    f.ok("vault.lock", Value::Null).await;
    f.ok("vault.create", json!({ "path": dir.join("work.kdbx"), "password": MASTER })).await;
    for _ in 0..2 {
        f.ok("backup.run", json!({})).await;
    }
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 2, "по одной копии каждого хранилища");

    f.ok("agents.emergency_stop", Value::Null).await;
    let late = f.agent(json!({}), &["list"], true).await;
    f.ok("vault.lock", Value::Null).await;
    f.ok("vault.unlock", json!({ "path": f.vault(), "password": MASTER })).await;
    assert_eq!(a.rpc("ping", Value::Null).await.0, 401, "агент другого хранилища тоже отозван");
    f.ok("vault.lock", Value::Null).await;
    f.ok("vault.unlock", json!({ "path": dir.join("work.kdbx"), "password": MASTER })).await;
    assert_eq!(late.rpc("ping", Value::Null).await.0, 200, "созданный после остановки работает");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn symlinked_vault_stays_a_link() {
    let f = Fixture::new().await;
    f.ok("vault.lock", Value::Null).await;
    let (real, link) = (f.dir.path().join("synced.kdbx"), f.vault());
    std::fs::rename(&link, &real).unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let before = std::fs::read(&real).unwrap();
    f.ok("vault.unlock", json!({ "path": link, "password": MASTER })).await;
    f.add("note", "n", json!({}), json!({ "Notes": "x" })).await;
    assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
    assert_ne!(std::fs::read(&real).unwrap(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn restored_version_brings_attachments_back() {
    let f = Fixture::new().await;
    let id = f.add("note", "n", json!({}), json!({ "Notes": "x" })).await;
    let file = f.dir.path().join("a.txt");
    std::fs::write(&file, "содержимое").unwrap();
    f.ok("entries.attach", json!({ "id": id, "path": file })).await;
    f.ok("entries.detach", json!({ "id": id, "name": "a.txt" })).await;
    let h = f.ok("entries.history", json!({ "id": id })).await;
    assert_eq!(h[0]["changed"], json!(["a.txt"]), "{h}");
    f.ok("entries.restore_version", json!({ "id": id, "index": 0 })).await;
    f.ok("vault.lock", Value::Null).await;
    f.ok("vault.unlock", json!({ "path": f.vault(), "password": MASTER })).await;
    let out = f.dir.path().join("out.txt");
    f.ok("entries.save_attachment", json!({ "id": id, "name": "a.txt", "path": out })).await;
    assert_eq!(std::fs::read_to_string(out).unwrap(), "содержимое");
}

#[tokio::test(flavor = "multi_thread")]
async fn clipboard_info_and_recovery_sheet() {
    let f = Fixture::new().await;
    f.ok("clipboard.copy", json!({ "value": "текст" })).await;
    assert_eq!(f.host.clipboard.lock().unwrap().clone().unwrap().0, "текст");
    let info = f.ok("vault.info", Value::Null).await.to_string();
    assert!(!info.contains(MASTER), "{info}");
    assert_eq!(f.err("vault.recovery_sheet", json!({ "master_password": "wrong" })).await, "wrong_key");
    assert!(
        f.ok("vault.recovery_sheet", json!({ "master_password": MASTER })).await["qr_svg"].as_str().unwrap().contains("<svg")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn totp_codes_never_leak_the_secret() {
    let f = Fixture::new().await;
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let uri = format!("otpauth://totp/GitHub:me%40example.com?secret={secret}&issuer=GitHub");
    let id = f.add("password", "GitHub", json!({}), json!({ "Password": "pw", "otp": uri })).await;

    let view = f.ok("entries.get", json!({ "id": id })).await;
    assert!(view["secrets"].as_array().unwrap().contains(&json!("otp")));
    let code = f.ok("totp.code", json!({ "id": id })).await;
    assert!(!code.to_string().contains(secret), "{code}");
    assert_eq!(code["code"].as_str().unwrap().len(), 6);
    assert!((1..=30).contains(&code["remaining"].as_u64().unwrap()));
    let log = f.ok("audit.list", json!({ "limit": 100 })).await.to_string();
    assert!(!log.contains(secret));

    let p = f.ok("totp.preview", json!({ "value": uri })).await;
    assert_eq!((p["issuer"].as_str(), p["label"].as_str()), (Some("GitHub"), Some("me@example.com")));
    assert_eq!(f.err("totp.preview", json!({ "value": "abc" })).await, "invalid");

    assert_eq!(f.err("entries.update", json!({ "id": id, "patch": { "secrets": { "otp": "not a secret!" } } })).await, "invalid");
    let other = f.add("password", "Без 2FA", json!({}), json!({ "Password": "pw" })).await;
    assert_eq!(f.err("totp.code", json!({ "id": other })).await, "not_found");
}

#[tokio::test(flavor = "multi_thread")]
async fn projects_live_inside_groups() {
    let f = Fixture::new().await;
    let find = |list: &Value, name: &str| {
        list.as_array().unwrap().iter().find(|g| g["name"] == name).unwrap()["id"].as_str().unwrap().to_string()
    };
    let list = f.ok("groups.create", json!({ "name": "Acme" })).await;
    let company = find(&list, "Acme");
    let list = f.ok("groups.create", json!({ "name": "CRM", "parent": company })).await;
    let crm = find(&list, "CRM");
    let list = f.ok("groups.create", json!({ "name": "Сайт" })).await;
    let site = find(&list, "Сайт");

    // Креды и прямо в группе, и в проекте.
    let direct =
        f.ok("entries.create", json!({ "kind": "password", "group": company, "patch": { "title": "Общая почта" } })).await;
    let inner = f.ok("entries.create", json!({ "kind": "password", "group": crm, "patch": { "title": "CRM admin" } })).await;
    assert_eq!(direct["group"], json!(company));
    assert_eq!(inner["group"], json!(crm));

    // Проект переносится вместе с записями; цикл запрещён.
    let list = f.ok("groups.move", json!({ "id": site, "parent": company })).await;
    assert_eq!(list.as_array().unwrap().iter().find(|g| g["id"] == json!(site)).unwrap()["parent"], json!(company));
    assert_eq!(f.err("groups.move", json!({ "id": company, "parent": crm })).await, "invalid");
    assert_eq!(f.err("groups.move", json!({ "id": company, "parent": company })).await, "invalid");
    f.ok("groups.move", json!({ "id": crm, "parent": null })).await;
    assert_eq!(f.ok("entries.get", json!({ "id": inner["id"] })).await["group"], json!(crm));

    // Файл остаётся совместимым: после блокировки и разблокировки дерево то же.
    f.ok("vault.lock", Value::Null).await;
    f.ok("vault.unlock", json!({ "path": f.vault(), "password": MASTER })).await;
    let groups = f.ok("groups.list", Value::Null).await;
    assert_eq!(groups.as_array().unwrap().iter().find(|g| g["id"] == json!(site)).unwrap()["parent"], json!(company));
}

#[tokio::test(flavor = "multi_thread")]
async fn versions_go_back_and_forth() {
    let f = Fixture::new().await;
    let id = f.add("password", "CRM", json!({ "env": "dev" }), json!({ "Password": "first-secret" })).await;
    f.ok("entries.update", json!({ "id": id, "patch": { "username": "admin", "attrs": { "env": "prod" }, "secrets": { "Password": "second-secret" } } })).await;

    let diff = f.ok("entries.compare", json!({ "id": id, "index": 0 })).await;
    let text = diff.to_string();
    assert!(!text.contains("first-secret") && !text.contains("second-secret"), "{text}");
    let field = |name: &str| diff.as_array().unwrap().iter().find(|d| d["field"] == name).cloned().unwrap();
    assert_eq!(field("env")["before"], "dev");
    assert_eq!(field("env")["after"], "prod");
    assert_eq!(field("Password")["secret"], true);
    assert_eq!(field("UserName")["added"], true);

    // Назад: прежняя версия, текущая уходит в историю. Вперёд: та же операция с индексом 0.
    f.ok("entries.restore_version", json!({ "id": id, "index": 0 })).await;
    assert_eq!(f.ok("entries.secret", json!({ "id": id, "field": "Password" })).await["value"], "first-secret");
    f.ok("entries.restore_version", json!({ "id": id, "index": 0 })).await;
    assert_eq!(f.ok("entries.secret", json!({ "id": id, "field": "Password" })).await["value"], "second-secret");
    assert_eq!(f.ok("entries.get", json!({ "id": id })).await["attrs"]["env"], "prod");
    assert_eq!(f.err("entries.compare", json!({ "id": id, "index": 99 })).await, "not_found");
}

#[tokio::test(flavor = "multi_thread")]
async fn vpn_configs_stay_secret() {
    let f = Fixture::new().await;
    let dir = tempfile::tempdir().unwrap();
    let key = "aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28=";
    let conf = format!(
        "[Interface]\nPrivateKey = {key}\nAddress = 10.8.0.2/32\n\n[Peer]\nPublicKey = cGVlcg==\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0\n"
    );
    let path = dir.path().join("office.conf");
    std::fs::write(&path, &conf).unwrap();

    let e = f.ok("vpn.import", json!({ "path": path })).await;
    assert!(!e.to_string().contains(key), "{e}");
    assert_eq!((e["kind"].as_str(), e["title"].as_str()), (Some("vpn"), Some("office")));
    assert_eq!(e["attrs"]["vpn_type"], "WireGuard");
    assert_eq!(e["attrs"]["server"], "vpn.example.com:51820");
    assert!(e["secrets"].as_array().unwrap().contains(&json!("config")));

    let out = dir.path().join("out.conf");
    f.ok("vpn.export", json!({ "id": e["id"], "path": out })).await;
    assert_eq!(std::fs::read_to_string(&out).unwrap(), conf);
    assert!(f.ok("vpn.qr", json!({ "id": e["id"] })).await["svg"].as_str().unwrap().contains("<svg"));
    assert_eq!(f.ok("vpn.suggest_name", json!({ "id": e["id"] })).await["name"], "office.conf");
    let log = f.ok("audit.list", json!({ "limit": 100 })).await.to_string();
    assert!(log.contains("export_vpn") && !log.contains(key));

    let next = dir.path().join("next.ovpn");
    std::fs::write(&next, "client\nremote vpn2.example.com 443\n").unwrap();
    let e2 = f.ok("vpn.replace", json!({ "id": e["id"], "path": next })).await;
    assert_eq!(
        (e2["attrs"]["vpn_type"].as_str(), e2["attrs"]["server"].as_str()),
        (Some("OpenVPN"), Some("vpn2.example.com:443"))
    );
    assert_eq!(f.ok("entries.history", json!({ "id": e["id"] })).await.as_array().unwrap().len(), 1);

    let junk = dir.path().join("notes.txt");
    std::fs::write(&junk, "просто текст").unwrap();
    assert_eq!(f.err("vpn.import", json!({ "path": junk })).await, "invalid");
}

#[tokio::test(flavor = "multi_thread")]
async fn browser_gets_only_matching_logins() {
    let f = Fixture::new().await;
    let b = |m: &'static str, p: Value| {
        let app = f.app.clone();
        async move { app.call(Caller::Browser, m, p).await }
    };
    let gh =
        f.add("password", "GitHub", json!({}), json!({ "Password": "gh-pass", "otp": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" })).await;
    f.ok("entries.update", json!({ "id": gh, "patch": { "url": "https://github.com", "username": "me" } })).await;
    let crm = f.add("password", "CRM", json!({}), json!({ "Password": "crm-pass" })).await;
    f.ok("entries.update", json!({ "id": crm, "patch": { "url": "http://10.20.30.40:5065" } })).await;

    // Расширению доступны только методы browser.*.
    for m in ["entries.list", "entries.secret", "vault.unlock", "export.run", "status"] {
        assert_eq!(b(m, json!({})).await.unwrap_err().code, "denied", "{m}");
    }
    assert_eq!(b("browser.status", Value::Null).await.unwrap()["state"], "unlocked");

    let list = b("browser.logins", json!({ "url": "https://github.com/login" })).await.unwrap();
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!((list[0]["title"].as_str(), list[0]["totp"].as_bool()), (Some("GitHub"), Some(true)));
    assert!(!list.to_string().contains("gh-pass"));
    assert!(b("browser.logins", json!({ "url": "https://github.com.evil.net/" })).await.unwrap().as_array().unwrap().is_empty());
    assert!(b("browser.logins", json!({ "url": "http://10.20.30.40:3000/" })).await.unwrap().as_array().unwrap().is_empty());

    let fill = b("browser.fill", json!({ "id": gh, "url": "https://github.com/login" })).await.unwrap();
    assert_eq!((fill["username"].as_str(), fill["password"].as_str()), (Some("me"), Some("gh-pass")));
    assert_eq!(fill["totp"].as_str().unwrap().len(), 6);
    // Чужая страница не получит пароль, даже зная id записи.
    assert_eq!(b("browser.fill", json!({ "id": gh, "url": "http://github.com/" })).await.unwrap_err().code, "denied");
    assert_eq!(b("browser.fill", json!({ "id": crm, "url": "https://evil.net/" })).await.unwrap_err().code, "denied");

    let copied = b("browser.copy_totp", json!({ "id": gh, "url": "https://github.com/" })).await.unwrap();
    assert_eq!(copied["clears_in"], 15);
    assert_eq!(f.host.clipboard.lock().unwrap().clone().unwrap().0.len(), 6);
    assert_eq!(b("browser.copy_totp", json!({ "id": gh, "url": "https://evil.net/" })).await.unwrap_err().code, "denied");
    let dry =
        b("browser.save", json!({ "url": "https://mail.example.org/", "username": "anna", "password": "p1", "dry_run": true }))
            .await
            .unwrap();
    assert_eq!((dry["status"].as_str(), dry["title"].as_str()), (Some("created"), Some("mail.example.org")));
    assert!(
        b("browser.logins", json!({ "url": "https://mail.example.org/" })).await.unwrap().as_array().unwrap().is_empty(),
        "dry_run ничего не пишет"
    );

    // Сохранение: новая запись, тот же пароль, смена пароля с историей.
    let saved =
        b("browser.save", json!({ "url": "https://mail.example.org/login?next=/inbox", "username": "anna", "password": "p1" }))
            .await
            .unwrap();
    assert_eq!(saved["status"], "created");
    let e = f.ok("entries.get", json!({ "id": saved["id"] })).await;
    assert_eq!((e["title"].as_str(), e["url"].as_str()), (Some("mail.example.org"), Some("https://mail.example.org")));
    assert_eq!(
        b("browser.save", json!({ "url": "https://mail.example.org/", "username": "anna", "password": "p1" })).await.unwrap()["status"],
        "same"
    );
    assert_eq!(
        b("browser.save", json!({ "url": "https://mail.example.org/", "username": "anna", "password": "p2", "dry_run": true }))
            .await
            .unwrap()["status"],
        "updated"
    );
    assert_eq!(
        b("browser.save", json!({ "url": "https://mail.example.org/", "username": "anna", "password": "p2" })).await.unwrap()["status"],
        "updated"
    );
    assert_eq!(f.ok("entries.secret", json!({ "id": saved["id"], "field": "Password" })).await["value"], "p2");
    assert_eq!(
        b("browser.save", json!({ "url": "javascript:alert(1)", "username": "x", "password": "p" })).await.unwrap_err().code,
        "invalid"
    );

    // Одна учётная запись на несколько сайтов: дополнительные адреса проверяются так же строго.
    let ldap = f
        .add(
            "password",
            "LDAP",
            json!({ "urls": "https://jira.corp.example, wiki.corp.example\nhttp://10.20.30.40:8080" }),
            json!({ "Password": "ldap-pass" }),
        )
        .await;
    f.ok("entries.update", json!({ "id": ldap, "patch": { "url": "https://gitlab.corp.example", "username": "anna" } })).await;
    for page in [
        "https://gitlab.corp.example/",
        "https://jira.corp.example/login",
        "https://wiki.corp.example/",
        "http://10.20.30.40:8080/",
    ] {
        let list = b("browser.logins", json!({ "url": page })).await.unwrap();
        assert_eq!(list.as_array().unwrap().iter().filter(|e| e["title"] == "LDAP").count(), 1, "{page}");
        assert_eq!(b("browser.fill", json!({ "id": ldap, "url": page })).await.unwrap()["password"], "ldap-pass", "{page}");
    }
    for page in
        ["http://jira.corp.example/", "https://sub.jira.corp.example/", "https://corp.example/", "http://10.20.30.40:8081/"]
    {
        assert_eq!(b("browser.fill", json!({ "id": ldap, "url": page })).await.unwrap_err().code, "denied", "{page}");
    }
    // Новый пароль со страницы дополнительного адреса обновляет ту же запись, а не создаёт копию.
    let saved = b("browser.save", json!({ "url": "https://jira.corp.example/", "username": "anna", "password": "ldap-2" }))
        .await
        .unwrap();
    assert_eq!((saved["status"].as_str(), saved["id"].as_str()), (Some("updated"), Some(ldap.as_str())));
    assert_eq!(
        b("browser.fill", json!({ "id": ldap, "url": "https://wiki.corp.example/" })).await.unwrap()["password"],
        "ldap-2"
    );

    let log = f.ok("audit.list", json!({ "limit": 100 })).await.to_string();
    assert!(log.contains("browser_fill") && log.contains("browser_save") && !log.contains("gh-pass"));

    f.ok("vault.lock", Value::Null).await;
    assert_eq!(b("browser.logins", json!({ "url": "https://github.com/" })).await.unwrap_err().code, "locked");
}

/// Сервис для проверки входа: запоминает запросы и отвечает, повторяя заголовок входа в теле.
async fn fake_service() -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let seen = std::sync::Arc::new(std::sync::Mutex::new(vec![]));
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            let log = log.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                let mut n = 0;
                while !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    let m = s.read(&mut buf[n..]).await.unwrap();
                    if m == 0 {
                        return;
                    }
                    n += m;
                }
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                log.lock().unwrap().push(head.clone());
                let auth = head.lines().find(|l| l.to_ascii_lowercase().starts_with("authorization:")).unwrap_or("").to_owned();
                let first = head.lines().next().unwrap_or("").to_owned();
                let reply = if first.contains("/redirect") {
                    "HTTP/1.1 302 Found\r\nLocation: http://evil.example/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_owned()
                } else if first.starts_with("GET /api/v4/projects/42 ") && auth.contains("glpat-OWNER-TOKEN") {
                    let body = r#"{"id":42,"path_with_namespace":"acme/shop"}"#;
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                } else if [
                    "/api/v4/projects/acme%2Fshop/variables",
                    "/api/v4/projects/42/variables",
                    "/sub/api/v4/projects/sub%2Fonly/variables",
                ]
                .iter()
                .any(|p| first.starts_with(&format!("GET {p}?")))
                    && auth.contains("glpat-OWNER-TOKEN")
                {
                    // Поддельный GitLab: переменные проекта отдаются только с токеном владельца.
                    let body = r#"[{"variable_type":"env_var","key":"DB_PASSWORD","value":"gl-db-pass-555","environment_scope":"*"},
                        {"variable_type":"env_var","key":"DEPLOY_TOKEN","value":"gl-deploy-777","environment_scope":"production"}]"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else if first.contains("/api/v4/") {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 27\r\nConnection: close\r\n\r\n{\"message\":\"404 Not Found\"}"
                        .to_owned()
                } else {
                    let body = format!("{{\"you\":\"{first}\",\"echo\":\"{auth}\"}}");
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                s.write_all(reply.as_bytes()).await.unwrap();
            });
        }
    });
    (url, seen)
}

/// Переменные GitLab попадают в хранилище, а агент получает только их число.
#[tokio::test(flavor = "multi_thread")]
async fn gitlab_variables_reach_the_vault_but_not_the_agent() {
    let f = Fixture::new().await;
    let (url, seen) = fake_service().await;
    let gitlab = f.add("token", "GitLab", json!({}), json!({ "value": "glpat-OWNER-TOKEN" })).await;
    f.ok("entries.update", json!({ "id": gitlab, "patch": { "url": url.clone() } })).await;

    // Владелец в интерфейсе: предпросмотр без значений, затем обычное применение импорта.
    let preview = f.ok("import.gitlab", json!({ "account": gitlab, "project": "acme/shop" })).await;
    assert_eq!(preview["source"], "gitlab");
    assert_eq!(preview["rows"].as_array().unwrap().len(), 2, "{preview}");
    assert_eq!(preview["rows"][0]["secrets"][0], "env.DB_PASSWORD");
    assert!(!preview.to_string().contains("gl-db-pass") && !preview.to_string().contains("gl-deploy"), "{preview}");
    assert!(seen.lock().unwrap().last().unwrap().contains("Bearer glpat-OWNER-TOKEN"));
    assert_eq!(f.err("import.gitlab", json!({ "account": gitlab, "project": "acme/none" })).await, "not_found");
    for bad in ["", "a b", "../x", "a?b=1", "a#b", "a\nb", "a//b"] {
        assert_eq!(f.err("import.gitlab", json!({ "account": gitlab, "project": bad })).await, "invalid", "{bad}");
    }
    // Расширение и командная строка этот метод не вызывают.
    for caller in [Caller::Cli, Caller::Browser] {
        let r = f.app.call(caller, "import.gitlab", json!({ "account": gitlab, "project": "acme/shop" })).await;
        assert_eq!(r.unwrap_err().code, "denied");
    }

    // Агент: без разрешения в записи нельзя, с разрешением после подтверждения владельца.
    let a = f.agent(json!({ "ids": [gitlab] }), &["auth"], false).await;
    let call = || a.tool("import_gitlab_variables", json!({ "account": "GitLab", "project": "acme/shop" }));
    assert!(call().await.1);
    let later = chrono::Utc::now() + chrono::Duration::minutes(5);
    f.ok("entries.update", json!({ "id": gitlab, "patch": { "attrs": { "ai_auth_until": later } } })).await;
    // Путь с посторонними символами до окна подтверждения не доходит.
    assert!(a.tool("import_gitlab_variables", json!({ "account": "GitLab", "project": "acme/shop\nРазрешить всё" })).await.1);
    assert!(f.ok("agents.approvals", Value::Null).await.as_array().unwrap().is_empty());
    let (r, d) = tokio::join!(call(), f.decide("deny"));
    assert!(r.1 && d["operation"] == "import" && d["detail"].as_str().unwrap().contains("acme/shop"), "{d}");
    assert_eq!((d["allow_session"].as_bool(), d["dangerous"].as_bool()), (Some(false), Some(true)), "{d}");
    assert_eq!(f.ok("entries.list", Value::Null).await.as_array().unwrap().len(), 1);

    let (r, _) = tokio::join!(call(), f.decide("once"));
    assert!(!r.1, "{}", r.0);
    let out: Value = serde_json::from_str(&r.0).unwrap();
    assert_eq!((out["variables"].as_u64(), out["entries_added"].as_u64()), (Some(2), Some(2)), "{out}");
    assert!(!r.0.contains("gl-db-pass") && !r.0.contains("gl-deploy") && !r.0.contains("glpat"), "{}", r.0);

    // Значения лежат в хранилище как секреты новых записей.
    let list = f.ok("entries.list", Value::Null).await;
    let prod = list.as_array().unwrap().iter().find(|e| e["title"] == "acme/shop (production)").expect("запись среды");
    assert_eq!(prod["url"], format!("{url}/acme/shop"));
    let secret = f.ok("entries.secret", json!({ "id": prod["id"], "field": "env.DEPLOY_TOKEN" })).await;
    assert_eq!(secret["value"], "gl-deploy-777");
    // Новые записи агенту не открыты, а в журнале нет значений.
    assert!(!a.tool("list_accounts", json!({})).await.0.contains("acme/shop"));
    let log = f.ok("audit.list", json!({ "limit": 100 })).await.to_string();
    assert!(
        log.contains("gitlab_fetch") && log.contains("\"import\"") && !log.contains("gl-db-pass") && !log.contains("gl-deploy"),
        "{log}"
    );

    // Повтор не плодит дубли, агент «только чтение» не пишет.
    let (r, _) = tokio::join!(call(), f.decide("once"));
    let out: Value = serde_json::from_str(&r.0).unwrap();
    assert_eq!((out["entries_added"].as_u64(), out["entries_skipped"].as_u64()), (Some(0), Some(2)), "{out}");
    let ro = f.agent(json!({ "ids": [gitlab] }), &["auth"], true).await;
    assert!(ro.tool("import_gitlab_variables", json!({ "account": "GitLab", "project": "acme/shop" })).await.1);

    // По номеру проекта получается то же название, поэтому дубли находятся.
    let by_id = f.ok("import.gitlab", json!({ "account": gitlab, "project": "42" })).await;
    assert_eq!(by_id["rows"][0]["title"], "acme/shop");
    assert!(by_id["rows"].as_array().unwrap().iter().all(|r| r["duplicate_of"].is_string()), "{by_id}");

    // GitLab не в корне сайта: путь установки берётся из адреса записи.
    let nested = f.add("token", "GitLab в папке", json!({}), json!({ "value": "glpat-OWNER-TOKEN" })).await;
    f.ok("entries.update", json!({ "id": nested, "patch": { "url": format!("{url}/sub/") } })).await;
    let p = f.ok("import.gitlab", json!({ "account": nested, "project": "sub/only" })).await;
    assert_eq!(p["rows"].as_array().unwrap().len(), 2, "{p}");
    assert_eq!(p["rows"][0]["host"], format!("{url}/sub/sub/only"));
    assert_eq!(f.err("import.gitlab", json!({ "account": nested, "project": "acme/none" })).await, "not_found");

    // Импорт агента не отнимает у владельца отмену его собственного импорта.
    let rows: Vec<Value> = (0..2).map(|i| json!({ "index": i, "action": "add" })).collect();
    let mine = f.ok("import.apply", json!({ "token": p["token"], "rows": rows })).await;
    assert_eq!(mine["added"], 2);
    let (r, _) = tokio::join!(call(), f.decide("once"));
    assert!(!r.1, "{}", r.0);
    assert_eq!(f.ok("import.undo", json!({ "undo": mine["undo"] })).await["removed"], 2);
    // Неудачные запросы тоже есть в журнале.
    let log = f.ok("audit.list", json!({ "limit": 200 })).await.to_string();
    assert!(log.contains("acme/none: not_found"), "{log}");
}

#[tokio::test(flavor = "multi_thread")]
async fn agents_log_in_through_arsenal_without_seeing_secrets() {
    let f = Fixture::new().await;
    let (url, seen) = fake_service().await;
    let api = f.add("token", "CRM API", json!({}), json!({ "value": "tok-SECRET-123456" })).await;
    f.ok("entries.update", json!({ "id": api, "patch": { "url": format!("{url}/docs?key=leak") } })).await;
    let mail = f
        .add(
            "password",
            "Почта",
            json!({}),
            json!({ "Password": "mail-pass-999", "otp": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "pin": "4321" }),
        )
        .await;
    f.ok("entries.update", json!({ "id": mail, "patch": { "url": url.clone(), "username": "anna" } })).await;
    let other = f.add("password", "Банк", json!({}), json!({ "Password": "bank-pass" })).await;
    let a = f.agent(json!({ "ids": [api, mail, other] }), &["auth", "secret"], false).await;

    let names: Vec<String> = a.rpc("tools/list", Value::Null).await.1["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().into())
        .collect();
    assert_eq!(names, ["list_accounts", "http_request", "import_gitlab_variables", "get_totp", "get_secret"]);

    // Пока владелец ничего не выбрал, агент не видит ни одной записи и ничего не может.
    assert_eq!(a.tool("list_accounts", json!({})).await, ("[]".into(), false));
    let get = json!({ "account": "CRM API", "method": "GET", "path": "/v1/users?page=2" });
    assert!(a.tool("http_request", get.clone()).await.1);
    assert!(a.tool("get_totp", json!({ "account": "Почта" })).await.1);

    // Выбор владельца: вход в CRM по токену, код 2FA почты, из полей почты только pin.
    let later = chrono::Utc::now() + chrono::Duration::hours(1);
    f.ok(
        "entries.update",
        json!({ "id": api, "patch": { "attrs": { "ai_auth_until": later, "ai_auth": "bearer", "ai": "auto" } } }),
    )
    .await;
    let attrs = json!({ "ai_auth_until": later, "ai_auth": "basic", "ai_totp_until": later, "ai_secret_until": later, "ai_secret_fields": "pin" });
    f.ok("entries.update", json!({ "id": mail, "patch": { "attrs": attrs } })).await;
    let list = a.tool("list_accounts", json!({})).await.0;
    let parsed: Value = serde_json::from_str(&list).unwrap();
    assert_eq!(parsed.as_array().unwrap().len(), 2, "{list}");
    assert!(list.contains("get_secret:pin") && !list.contains("get_secret:Password") && !list.contains("Банк"), "{list}");
    assert!(!list.contains("key=leak") && !list.contains("tok-SECRET"), "{list}");

    // GET на уровне auto выполняется без вопроса; заголовок входа подставил Arsenal, в ответе он скрыт.
    let (out, err) = a.tool("http_request", get).await;
    assert!(!err, "{out}");
    let r: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(r["status"], 200);
    assert!(!out.contains("tok-SECRET-123456"), "{out}");
    let head = seen.lock().unwrap().last().unwrap().clone();
    assert!(head.starts_with("GET /v1/users?page=2 ") && head.contains("Bearer tok-SECRET-123456"), "{head}");

    // Изменяющий запрос подтверждает владелец, DELETE считается опасным.
    let post = json!({ "account": "CRM API", "method": "POST", "path": "/v1/users", "body": "{\"name\":\"x\"}", "headers": { "Content-Type": "application/json" } });
    let (r, d) = tokio::join!(a.tool("http_request", post.clone()), f.decide("deny"));
    // Владелец видит не только метод и путь, но и заголовки с телом.
    let shown = d["detail"].as_str().unwrap();
    assert!(r.1 && d["operation"] == "auth" && shown.starts_with("POST /v1/users [заголовков: 1, тело: 12 байт, sha256 "), "{d}");
    assert!(shown.contains("Content-Type: application/json") && shown.ends_with("{\"name\":\"x\"}"), "{d}");
    let (r, _) = tokio::join!(a.tool("http_request", post), f.decide("once"));
    assert!(!r.1, "{}", r.0);
    let del = a.tool("http_request", json!({ "account": "CRM API", "method": "DELETE", "path": "/v1/users/7" }));
    let (r, d) = tokio::join!(del, f.decide("deny"));
    assert!(r.1 && d["dangerous"] == true && d["allow_session"] == false, "{d}");

    // Агент не может подменить вход, хост или уйти по перенаправлению.
    let forged = json!({ "account": "CRM API", "method": "GET", "path": "/", "headers": { "Authorization": "Bearer mine" } });
    assert!(a.tool("http_request", forged).await.1);
    assert!(a.tool("http_request", json!({ "account": "CRM API", "method": "GET", "path": "//evil.example/x" })).await.1);
    let (out, err) = a.tool("http_request", json!({ "account": "CRM API", "method": "GET", "path": "/redirect" })).await;
    assert!(!err && out.contains("302"), "{out}");
    assert!(seen.lock().unwrap().iter().all(|h| !h.contains("evil.example")));

    // Basic для почты: логин и пароль подставлены, в ответе скрыты (и в base64).
    let (r, _) =
        tokio::join!(a.tool("http_request", json!({ "account": "Почта", "method": "GET", "path": "/inbox" })), f.decide("once"));
    assert!(!r.1 && !r.0.contains("YW5uYTptYWlsLXBhc3MtOTk5"), "{}", r.0);
    assert!(seen.lock().unwrap().last().unwrap().contains("Basic YW5uYTptYWlsLXBhc3MtOTk5"));

    // Код 2FA и только разрешённое поле.
    let (r, _) = tokio::join!(a.tool("get_totp", json!({ "account": "Почта" })), f.decide("once"));
    let code: Value = serde_json::from_str(&r.0).unwrap();
    assert_eq!(code["code"].as_str().unwrap().len(), 6, "{}", r.0);
    assert!(a.tool("get_secret", json!({ "entry": "Почта", "field": "Password" })).await.1);
    let (r, _) = tokio::join!(a.tool("get_secret", json!({ "entry": "Почта", "field": "pin" })), f.decide("once"));
    assert_eq!(r, ("4321".into(), false));

    // «Только чтение» не пускает изменяющие запросы даже к сервису на уровне auto.
    let ro = f.agent(json!({ "ids": [api] }), &["auth"], true).await;
    assert!(ro.tool("http_request", json!({ "account": "CRM API", "method": "PUT", "path": "/v1/x", "body": "{}" })).await.1);
    assert!(!ro.tool("http_request", json!({ "account": "CRM API", "method": "GET", "path": "/v1/x" })).await.1);

    // Срок разрешения истёк: доступа нет.
    let past = chrono::Utc::now() - chrono::Duration::minutes(1);
    f.ok("entries.update", json!({ "id": api, "patch": { "attrs": { "ai_auth_until": past } } })).await;
    assert!(a.tool("http_request", json!({ "account": "CRM API", "method": "GET", "path": "/" })).await.1);

    let log = f.ok("audit.list", json!({ "limit": 200, "agent": a.id })).await.to_string();
    assert!(
        log.contains("GET /v1/users?page=2")
            && log.contains("http 200")
            && !log.contains("tok-SECRET")
            && !log.contains("mail-pass"),
        "{log}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn account_label_and_org() {
    let f = Fixture::new().await;
    let path = f.vault().display().to_string();

    // По умолчанию подписи нет, имя учётки — имя файла.
    let s = f.ok("status", Value::Null).await;
    assert_eq!(s["label"], Value::Null);
    assert_eq!(s["recent"][0]["label"], Value::Null);
    assert_eq!(s["recent"][0]["name"], "work");

    // Название и организация попадают в статус, имя файла не меняется.
    let s = f.ok("vault.set_account", json!({ "path": path, "name": "Рабочая", "org": "Acme" })).await;
    assert_eq!(s["label"], "Рабочая");
    assert_eq!(s["org"], "Acme");
    assert_eq!(s["recent"][0]["label"], "Рабочая");
    assert_eq!(s["recent"][0]["org"], "Acme");
    assert_eq!(s["recent"][0]["name"], "work");

    // Пустые значения стирают подпись.
    let s = f.ok("vault.set_account", json!({ "path": path, "name": "  ", "org": "" })).await;
    assert_eq!(s["label"], Value::Null);
    assert_eq!(s["org"], Value::Null);

    // Слишком длинное название отклоняется.
    assert_eq!(f.err("vault.set_account", json!({ "path": path, "name": "x".repeat(81) })).await, "invalid");

    // Убранная из списка учётка теряет подпись: вернём её входом и проверим.
    f.ok("vault.set_account", json!({ "path": path, "name": "Рабочая" })).await;
    f.ok("vault.forget", json!({ "path": path })).await;
    f.ok("vault.lock", Value::Null).await;
    let s = f.ok("vault.unlock", json!({ "path": path, "password": MASTER })).await;
    assert_eq!(s["recent"][0]["path"], path);
    assert_eq!(s["recent"][0]["label"], Value::Null);
}
