//! Настоящая программа `arsenal` против настоящего приложения. Сценарий с Ansible выполняется, если он установлен.
#![cfg(unix)]

use std::{
    path::Path,
    process::{Command, Output},
    sync::Arc,
};

use arsenal_app::{
    App, Caller,
    error::ApiError,
    host::{Host, Terminal},
    service,
};
use serde_json::{Value, json};

struct Quiet;

impl Host for Quiet {
    fn emit(&self, _: Value) {}
    fn copy_secret(&self, _: &str, _: u32) -> Result<(), ApiError> {
        Ok(())
    }
    fn terminals(&self) -> Vec<Terminal> {
        vec![]
    }
    fn open_terminal(&self, _: &str, _: &Path, _: &[String], _: &[(String, String)]) -> Result<(), ApiError> {
        Ok(())
    }
}

fn text(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn commands() {
    let dir = tempfile::tempdir().unwrap();
    // Канал открывается только в папке, недоступной другим пользователям.
    std::fs::set_permissions(dir.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let (agent, svc) = (dir.path().join("a.sock"), dir.path().join("s.sock"));
    let svc_path = svc.to_str().unwrap().to_owned();
    let run = |args: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_arsenal"));
        c.env("ARSENAL_SERVICE", &svc_path).args(args);
        tokio::task::block_in_place(|| c.output().unwrap())
    };
    assert_eq!(run(&["status"]).status.code(), Some(3), "приложение не запущено");
    assert_eq!(run(&["list", "--wrong"]).status.code(), Some(2));

    let app = App::start(&dir.path().join("data"), Arc::new(Quiet), agent.to_str().unwrap()).unwrap();
    service::serve(&app, &svc_path).unwrap();
    app.call(Caller::Ui, "settings.set", json!({ "cli_access": "allow", "confirm_key_use": false })).await.unwrap();
    assert_eq!(run(&["list"]).status.code(), Some(4));
    let vault = dir.path().join("v.kdbx");
    let ui = |m: &'static str, p: Value| {
        let app = app.clone();
        async move { app.call(Caller::Ui, m, p).await.unwrap_or_else(|e| panic!("{m}: {}", e.message)) }
    };
    ui("vault.create", json!({ "path": vault, "password": "master password 1" })).await;
    let key = ui("keys.generate", json!({ "title": "ключ", "algorithm": "ed25519", "comment": "" })).await;
    let attrs = json!({ "host": "10.0.0.5", "key": key["id"], "ansible_groups": "web" });
    let patch = json!({ "title": "web-1", "username": "deploy", "attrs": attrs, "secrets": { "Password": "p@ss 'q'" } });
    ui("entries.create", json!({ "kind": "server", "patch": patch })).await;
    let patch = json!({ "title": "ansible-vault", "secrets": { "Password": "vault-pass" } });
    ui("entries.create", json!({ "kind": "password", "patch": patch })).await;

    assert_eq!(text(&run(&["get", "web-1", "--field", "Password"])), "p@ss 'q'", "без перевода строки");
    assert_eq!(text(&run(&["get", "web-1", "--field=host"])), "10.0.0.5");
    assert!(!text(&run(&["get", "web-1", "--json"])).contains("p@ss"));
    assert_eq!(text(&run(&["vault-password", "ansible-vault"])), "vault-pass");
    assert_eq!(run(&["get", "нет такой"]).status.code(), Some(5));
    assert_eq!(
        serde_json::from_str::<Value>(&text(&run(&["list", "--kind", "server", "--json"]))).unwrap().as_array().unwrap().len(),
        1
    );
    let inv: Value = serde_json::from_str(&text(&run(&["inventory", "--list"]))).unwrap();
    assert_eq!(inv["_meta"]["hostvars"]["web-1"]["ansible_host"], "10.0.0.5", "{inv}");
    assert_eq!(run(&["inventory", "--host", "x"]).status.code(), Some(5));

    // Ключ виден настоящему ssh-add через agent-env и через мост.
    assert!(run(&["agent-add", "web-1"]).status.success());
    let keys = |sock: &Path| {
        let mut c = Command::new("ssh-add");
        c.arg("-l").env("SSH_AUTH_SOCK", sock);
        text(&tokio::task::block_in_place(|| c.output().unwrap()))
    };
    let print = key["attrs"]["fingerprint"].as_str().unwrap();
    assert!(text(&run(&["agent-env"])).contains(agent.to_str().unwrap()));
    assert!(keys(&agent).contains(print));
    let bridge = dir.path().join("b.sock");
    let mut child = Command::new(env!("CARGO_BIN_EXE_arsenal"))
        .env("ARSENAL_SERVICE", &svc_path)
        .args(["agent-bridge", "--socket"])
        .arg(&bridge)
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if bridge.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    assert!(keys(&bridge).contains(print));
    let _ = child.kill();
    let _ = child.wait();

    ansible(dir.path(), &svc_path, print);

    assert!(run(&["lock"]).status.success());
    assert!(!keys(&agent).contains(print), "после блокировки ключей нет");
    assert_eq!(run(&["agent-relay"]).status.code(), Some(4));
    assert_eq!(run(&["get", "web-1", "--field", "Password"]).status.code(), Some(4));
}

/// Настоящий Ansible с плагинами коллекции и скриптами.
fn ansible(dir: &Path, service: &str, fingerprint: &str) {
    if Command::new("ansible-playbook").arg("--version").output().is_err() {
        assert!(std::env::var_os("ARSENAL_REQUIRE_TOOLS").is_none(), "нужен ansible");
        eprintln!("пропущено: нет ansible");
        return;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../integrations/ansible");
    let run = |program: &Path, args: &[&str]| {
        let mut c = Command::new(program);
        c.args(args)
            .current_dir(dir)
            .env("ARSENAL_SERVICE", service)
            .env("ARSENAL_BIN", env!("CARGO_BIN_EXE_arsenal"))
            .env("ARSENAL_VAULT_ENTRY", "ansible-vault")
            .env("ANSIBLE_LOOKUP_PLUGINS", root.join("plugins/lookup"))
            .env("ANSIBLE_INVENTORY_PLUGINS", root.join("plugins/inventory"))
            .env("ANSIBLE_COLLECTIONS_PATH", dir.join("collections"))
            .env("LC_ALL", "C.UTF-8");
        let o = tokio::task::block_in_place(|| c.output().unwrap());
        assert!(o.status.success(), "{program:?} {args:?}\n{}\n{}", text(&o), String::from_utf8_lossy(&o.stderr));
        text(&o)
    };
    let coll = dir.join("collections/ansible_collections/arsenal");
    std::fs::create_dir_all(&coll).unwrap();
    std::os::unix::fs::symlink(root.canonicalize().unwrap(), coll.join("vault")).unwrap();

    let script = root.join("scripts/arsenal-inventory");
    let out = run(Path::new("python3"), &[script.to_str().unwrap(), "--list"]);
    assert!(out.contains("10.0.0.5"), "{out}");

    std::fs::write(dir.join("play.yml"), "- hosts: web-1\n  gather_facts: false\n  connection: local\n  tasks:\n    - assert:\n        that:\n          - lookup('arsenal.vault.arsenal', 'web-1', field='Password') == \"p@ss 'q'\"\n          - ansible_host == '10.0.0.5'\n").unwrap();
    std::fs::write(dir.join("inv.arsenal.yml"), "plugin: arsenal.vault.arsenal\n").unwrap();
    run(Path::new("ansible-playbook"), &["-i", "inv.arsenal.yml", "play.yml"]);

    // Мост WSL: запускает arsenal agent-relay на каждое подключение.
    let bridge = root.join("scripts/arsenal-agent-bridge");
    let sock = dir.join("wsl.sock");
    run(Path::new("python3"), &[bridge.to_str().unwrap(), "--socket", sock.to_str().unwrap()]);
    let o = Command::new("ssh-add").arg("-l").env("SSH_AUTH_SOCK", &sock).output().unwrap();
    assert!(text(&o).contains(fingerprint), "{}", String::from_utf8_lossy(&o.stderr));
    run(Path::new("python3"), &[bridge.to_str().unwrap(), "-k", "--socket", sock.to_str().unwrap()]);
}

/// Посредник браузера: настоящий процесс, кадры как от Chrome, ответы от приложения.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn browser_host_relays_only_browser_methods() {
    use std::io::{Read, Write};
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let (agent, browser) = (dir.path().join("a.sock"), dir.path().join("b.sock"));
    let app = App::start(&dir.path().join("data"), Arc::new(Quiet), agent.to_str().unwrap()).unwrap();
    service::serve_as(&app, browser.to_str().unwrap(), Caller::Browser).unwrap();
    app.call(Caller::Ui, "vault.create", json!({ "path": dir.path().join("v.kdbx"), "password": "master password 1" }))
        .await
        .unwrap();
    let patch = json!({ "title": "GitHub", "username": "me", "url": "https://github.com", "secrets": { "Password": "gh-pass" } });
    let e = app.call(Caller::Ui, "entries.create", json!({ "kind": "password", "patch": patch })).await.unwrap();

    let messages = [
        json!({ "id": 1, "method": "browser.logins", "params": { "url": "https://github.com/login" } }),
        json!({ "id": 2, "method": "browser.fill", "params": { "id": e["id"], "url": "https://github.com/login" } }),
        json!({ "id": 3, "method": "browser.fill", "params": { "id": e["id"], "url": "https://evil.example/" } }),
        json!({ "id": 4, "method": "entries.secret", "params": { "id": e["id"], "field": "Password" } }),
    ];
    let mut input = Vec::new();
    for m in &messages {
        let text = m.to_string();
        input.extend_from_slice(&(text.len() as u32).to_ne_bytes());
        input.extend_from_slice(text.as_bytes());
    }
    let out = tokio::task::block_in_place(|| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_arsenal-browser-host"))
            .arg("chrome-extension://abopaideojignffgpiheeddonppkfcmk/")
            .env("ARSENAL_BROWSER_SERVICE", browser.to_str().unwrap())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&input).unwrap();
        let mut out = Vec::new();
        child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
        child.wait().unwrap();
        out
    });
    let mut answers = Vec::new();
    let mut rest = &out[..];
    while rest.len() >= 4 {
        let len = u32::from_ne_bytes(rest[..4].try_into().unwrap()) as usize;
        answers.push(serde_json::from_slice::<Value>(&rest[4..4 + len]).unwrap());
        rest = &rest[4 + len..];
    }
    assert_eq!(answers.len(), 4, "{answers:?}");
    assert_eq!(answers[0]["ok"][0]["title"], "GitHub");
    assert_eq!(answers[1]["ok"]["password"], "gh-pass");
    assert_eq!(answers[2]["error"]["code"], "denied");
    assert_eq!(answers[3]["error"]["code"], "denied");
}
