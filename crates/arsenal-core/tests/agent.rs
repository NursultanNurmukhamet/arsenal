use std::{process::Command, time::Duration};

use arsenal_core::{
    agent::Agent,
    ipc,
    sshkey::{self, KeyAlgorithm},
};
use ssh_key::SshSig;
use uuid::Uuid;

fn unique_endpoint() -> String {
    ipc::endpoint(&format!("t{}", &Uuid::new_v4().simple().to_string()[..12])).unwrap()
}

async fn ssh(program: &'static str, endpoint: String, args: Vec<String>) -> std::process::Output {
    tokio::task::spawn_blocking(move || {
        // На Windows нужен системный OpenSSH: сборка из Git не умеет named pipe.
        let program = if cfg!(windows) { format!(r"C:\Windows\System32\OpenSSH\{program}.exe") } else { program.into() };
        Command::new(program).env("SSH_AUTH_SOCK", endpoint).args(args).output().unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn openssh_lists_signs_and_key_expires() {
    let agent = Agent::start(&unique_endpoint()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    for alg in [KeyAlgorithm::Ed25519, KeyAlgorithm::Rsa4096] {
        agent.ring.clear();
        let key = sshkey::generate(alg, "arsenal test").unwrap();
        let public = key.public_key().clone();
        agent.ring.add(Uuid::new_v4(), key, "web-1", Duration::from_secs(60)).unwrap();

        let out = ssh("ssh-add", agent.endpoint().into(), vec!["-L".into()]).await;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(text.contains("web-1") && text.contains(public.to_openssh().unwrap().split(' ').nth(1).unwrap()));

        let (pk, data) = (dir.path().join("id.pub"), dir.path().join("data"));
        std::fs::write(&pk, public.to_openssh().unwrap()).unwrap();
        std::fs::write(&data, "hello").unwrap();
        let sig = dir.path().join("data.sig");
        let _ = std::fs::remove_file(&sig);
        let args = ["-Y", "sign", "-n", "file", "-f", pk.to_str().unwrap(), data.to_str().unwrap()];
        let out = ssh("ssh-keygen", agent.endpoint().into(), args.map(String::from).to_vec()).await;
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let sig = SshSig::from_pem(std::fs::read(&sig).unwrap()).unwrap();
        public.verify("file", b"hello", &sig).unwrap();
    }

    agent.ring.clear();
    let key = sshkey::generate(KeyAlgorithm::Ed25519, "").unwrap();
    agent.ring.add(Uuid::new_v4(), key, "short", Duration::from_millis(300)).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let out = ssh("ssh-add", agent.endpoint().into(), vec!["-l".into()]).await;
    assert_eq!(out.status.code(), Some(1), "просроченный ключ виден");
}

#[tokio::test]
async fn endpoint_cannot_be_hijacked() {
    let ep = unique_endpoint();
    let _a = Agent::start(&ep).unwrap();
    assert!(Agent::start(&ep).is_err());
}

#[tokio::test]
async fn malformed_requests_fail_safely() {
    let ring = arsenal_core::agent::KeyRing::default();
    for req in [&[][..], &[13], &[13, 255, 255, 255, 255], &[13, 0, 0, 0, 1, 0], &[17, 0], &[25]] {
        assert_eq!(ring.handle(req), [5]);
    }
}

#[test]
fn keys_encrypt_and_parse() {
    let key = sshkey::generate(KeyAlgorithm::Ed25519, "me@host").unwrap();
    let text = sshkey::to_openssh(&key, Some("фраза")).unwrap();
    let locked = sshkey::parse(&text, None).unwrap();
    assert!(sshkey::info(&locked).unwrap().encrypted);
    assert!(sshkey::parse(&text, Some("не та")).is_err());
    let open = sshkey::parse(&text, Some("фраза")).unwrap();
    let info = sshkey::info(&open).unwrap();
    assert!(!info.encrypted && info.weakness.is_none() && info.comment == "me@host");
    assert!(sshkey::matches(&open, &info.public_key).unwrap());
}
