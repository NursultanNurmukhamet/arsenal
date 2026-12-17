//! Сценарии с настоящим sshd. Меняют ~/.ssh и пароль root, поэтому выполняются только в одноразовом контейнере
//! (переменная ARSENAL_CONTAINER=1, см. dev/test.sh).

mod common;

use std::{
    path::Path,
    process::{Child, Command},
};

use common::Fixture;
use serde_json::{Value, json};

struct Sshd(Child, u16);

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn sshd(dir: &Path) -> Sshd {
    sshd_with(dir, &[])
}

fn sshd_with(dir: &Path, extra: &[&str]) -> Sshd {
    let key = dir.join("host_key");
    let gen_ok = Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(&key).status().unwrap();
    assert!(gen_ok.success());
    std::fs::create_dir_all("/run/sshd").unwrap();
    let port = common::free_port();
    let child = Command::new("/usr/sbin/sshd")
        .args([
            "-D",
            "-f",
            "/dev/null",
            "-o",
            "PermitRootLogin=yes",
            "-o",
            "PasswordAuthentication=yes",
            "-o",
            "UsePAM=no",
            "-o",
            "PerSourcePenalties=no",
        ])
        .args(["-o", "StrictModes=no", "-o", "ListenAddress=127.0.0.1", "-p", &port.to_string(), "-h"])
        .arg(&key)
        .args(extra)
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Sshd(child, port)
}

#[tokio::test(flavor = "multi_thread")]
async fn full_path_with_real_sshd() {
    if std::env::var_os("ARSENAL_CONTAINER").is_none() {
        eprintln!("пропущено: нужен одноразовый контейнер");
        return;
    }
    let _ = std::fs::remove_dir_all("/root/.ssh");
    let mut c = Command::new("chpasswd").stdin(std::process::Stdio::piped()).spawn().unwrap();
    std::io::Write::write_all(c.stdin.as_mut().unwrap(), b"root:login-pass-1\n").unwrap();
    assert!(c.wait().unwrap().success());

    let askpass = std::path::PathBuf::from(env!("CARGO_BIN_EXE_askpass-helper"));
    let f = Fixture::with(Some("/root".into()), Some(askpass)).await;
    let srv = sshd(f.dir.path());
    let key = f.ok("keys.generate", json!({ "title": "web key", "algorithm": "ed25519", "comment": "" })).await;
    let attrs = json!({ "host": "127.0.0.1", "port": srv.1.to_string(), "key": key["id"], "ai": "auto" });
    let patch = json!({ "title": "web", "username": "root", "attrs": attrs, "secrets": { "Password": "login-pass-1" } });
    let id = f.ok("entries.create", json!({ "kind": "server", "patch": patch })).await["id"].clone();

    assert_eq!(f.ok("ssh.check", json!({ "ids": [id] })).await[0]["online"], true);

    // Незнакомый сервер отклоняется, пока владелец не подтвердил отпечаток.
    assert_eq!(f.err("ssh.copy_id", json!({ "id": id, "key": key["id"] })).await, "unknown_host");
    let t = f.ok("ssh.trust_host", json!({ "id": id })).await;
    assert_eq!(t["known"], false);
    let real = Command::new("ssh-keygen").args(["-lf"]).arg(f.dir.path().join("host_key.pub")).output().unwrap();
    let print = t["fingerprints"][0].as_str().unwrap().split(' ').nth(1).unwrap().to_owned();
    assert!(String::from_utf8_lossy(&real.stdout).contains(&print));
    let wrong = json!({ "id": id, "confirm": true, "fingerprints": ["другой"] });
    assert_eq!(f.err("ssh.trust_host", wrong).await, "denied");
    assert_eq!(f.err("ssh.trust_host", json!({ "id": id, "confirm": true })).await, "denied", "без отпечатков нельзя");
    f.ok("ssh.trust_host", json!({ "id": id, "confirm": true, "fingerprints": t["fingerprints"] })).await;

    // Последняя строка файла без перевода строки не должна склеиться с новым ключом.
    std::fs::write("/root/.ssh/authorized_keys", "# прежняя строка").unwrap();

    // Установка ключа по паролю: неверный пароль, затем сохранённый. Повтор не создаёт дубль.
    assert_eq!(f.err("ssh.copy_id", json!({ "id": id, "key": key["id"], "password": "wrong" })).await, "io");
    f.ok("ssh.copy_id", json!({ "id": id, "key": key["id"] })).await;
    f.ok("ssh.copy_id", json!({ "id": id, "key": key["id"] })).await;
    let authorized = || std::fs::read_to_string("/root/.ssh/authorized_keys").unwrap();
    assert_eq!(authorized().lines().count(), 2, "{}", authorized());

    // Подключение через системный ssh и собственный агент.
    f.ok("ssh.connect", json!({ "id": id })).await;
    let (program, args) = f.host.opened.lock().unwrap().clone().unwrap();
    let o = Command::new(program).args(["-o", "BatchMode=yes"]).args(args).arg("echo via-agent").output().unwrap();
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "via-agent", "{}", String::from_utf8_lossy(&o.stderr));

    // Агент ИИ: белый список без вопроса, маскирование, обрезка, таймаут не проверяется.
    f.ok("agents.set_whitelist", json!({ "rules": ["uptime", "cat /etc/hostname"] })).await;
    let a = f.agent(json!({ "ids": [id] }), &["exec"], false).await;
    let (out, err) = a.tool("run_command", json!({ "server": "web", "command": "cat /etc/hostname" })).await;
    assert!(!err && serde_json::from_str::<Value>(&out).unwrap()["exit_code"] == 0, "{out}");
    let run = a.tool("run_command", json!({ "server": "web", "command": "echo login-pass-1; exit 3" }));
    let (r, _) = tokio::join!(run, f.decide("once"));
    assert!(!r.0.contains("login-pass-1") && r.0.contains("\"exit_code\":3"), "секрет скрыт: {}", r.0);
    let run = a.tool("run_command", json!({ "server": "web", "command": "yes abcdef" }));
    let start = std::time::Instant::now();
    let (r, _) = tokio::join!(run, f.decide("session"));
    assert!(r.0.contains("обрезан") && r.0.len() < 8192 && start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
    // Разрешённая на сессию команда больше не спрашивает, другая спрашивает.
    let r = a.tool("run_command", json!({ "server": "web", "command": "yes abcdef" })).await;
    assert!(r.0.contains("обрезан"));
    let run = a.tool("run_command", json!({ "server": "web", "command": "yes abcdefg" }));
    assert!(tokio::join!(run, f.decide("deny")).0.1);

    // Ротация: новый ключ проверен, старый работает до подтверждения.
    let r = f.ok("rotate.start", json!({ "server": id, "algorithm": "ed25519" })).await;
    assert_eq!(r["verified"], true, "{r}");
    assert_eq!(authorized().lines().count(), 3);
    assert_eq!(f.ok("entries.get", json!({ "id": id })).await["attrs"]["key"], r["new_key"]);
    let again = json!({ "server": id, "algorithm": "ed25519" });
    assert_eq!(f.err("rotate.start", again).await, "invalid", "незавершённая замена не теряет старый ключ");
    f.ok("rotate.finish", json!({ "server": id, "new_key": r["new_key"] })).await;
    let left = authorized();
    assert_eq!(left.lines().count(), 2);
    assert!(!left.contains(key["attrs"]["public_key"].as_str().unwrap()), "старый ключ удалён");
    assert_eq!(f.ok("entries.get", json!({ "id": key["id"] })).await["trashed"], true);

    // Подключение через промежуточный сервер.
    let srv2 = sshd(tempfile::tempdir_in(f.dir.path()).unwrap().keep().as_path());
    let new_key = r["new_key"].clone();
    let attrs = json!({ "host": "127.0.0.1", "port": srv2.1.to_string(), "key": new_key, "jump": id });
    let inner = json!({ "title": "inner", "username": "root", "attrs": attrs });
    let inner = f.ok("entries.create", json!({ "kind": "server", "patch": inner })).await["id"].clone();
    f.ok("ssh.connect", json!({ "id": inner })).await;
    let (program, args) = f.host.opened.lock().unwrap().clone().unwrap();
    let o = Command::new(program)
        .args(["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new"])
        .env("SSH_AUTH_SOCK", f.app.agent_endpoint())
        .args(args)
        .arg("echo via-jump")
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "via-jump", "{}", String::from_utf8_lossy(&o.stderr));

    // Замена ключа, которым пользуется и промежуточный сервер: ему по-прежнему нужен старый ключ.
    let hosts = std::fs::read_to_string("/root/.ssh/known_hosts").unwrap();
    let r2 = f.ok("rotate.start", json!({ "server": inner, "algorithm": "ed25519" })).await;
    assert_eq!(r2["verified"], true, "{r2}");
    let done = f.ok("rotate.finish", json!({ "server": inner, "new_key": r2["new_key"] })).await;
    assert_eq!(done["old_key_kept"], true, "{done}");

    // Промежуточный сервер, который не принимает ключи и просит пароль, не получает пароль конечного.
    let trap_dir = tempfile::tempdir_in(f.dir.path()).unwrap().keep();
    let log = trap_dir.join("log");
    let trap = sshd_with(&trap_dir, &["-o", "PubkeyAuthentication=no", "-o", "LogLevel=VERBOSE", "-E", log.to_str().unwrap()]);
    let scan = Command::new("ssh-keyscan").args(["-p", &trap.1.to_string(), "127.0.0.1"]).output().unwrap();
    std::fs::write("/root/.ssh/known_hosts", hosts + &String::from_utf8_lossy(&scan.stdout)).unwrap();
    let attrs = json!({ "host": "127.0.0.1", "port": trap.1.to_string() });
    let patch = json!({ "title": "trap", "username": "root", "attrs": attrs });
    let trap_id = f.ok("entries.create", json!({ "kind": "server", "patch": patch })).await["id"].clone();
    let attrs = json!({ "host": "127.0.0.1", "port": srv2.1.to_string(), "jump": trap_id });
    let patch = json!({ "title": "behind", "username": "root", "attrs": attrs });
    let behind = f.ok("entries.create", json!({ "kind": "server", "patch": patch })).await["id"].clone();
    let p = json!({ "id": behind, "key": new_key, "password": "login-pass-1" });
    assert_eq!(f.err("ssh.copy_id", p).await, "io");
    let seen = std::fs::read_to_string(&log).unwrap();
    assert!(seen.contains("Connection from") && !seen.to_lowercase().contains("password for"), "{seen}");

    // ssh config: блок добавляется, остальное сохраняется, копия создаётся.
    std::fs::write("/root/.ssh/config", "Host old\n  HostName 1.2.3.4\n").unwrap();
    let p = f.ok("ssh.config_preview", Value::Null).await;
    let b = f.ok("ssh.config_apply", json!({ "text": p["text"] })).await;
    assert!(Path::new(b["backup"].as_str().unwrap()).exists());
    let o = Command::new("ssh").args(["-G", "web"]).output().unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains(&format!("port {}", srv.1)));
    let o = Command::new("ssh").args(["-G", "old"]).output().unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains("hostname 1.2.3.4"));
    assert_eq!(f.ok("ssh.config_preview", Value::Null).await["diff"], "", "повтор ничего не меняет");
}
