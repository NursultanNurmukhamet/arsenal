//! Команды ssh. Подключения выполняет системный OpenSSH, ключ подаётся через ssh-agent Arsenal.

use std::{path::PathBuf, process::Stdio, time::Duration};

use arsenal_core::{
    agent::{Agent, KeyRing},
    ipc,
    model::{EntryView, Kind, is_safe_ssh_word},
    vault::Vault,
};
use ssh_key::PrivateKey;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{ApiError, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub id: Uuid,
    pub title: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    /// Промежуточные серверы в порядке прохождения: `user@host:port`.
    pub jumps: Vec<String>,
    /// Записи ключей самого сервера и промежуточных.
    pub keys: Vec<Uuid>,
}

fn hop(e: &EntryView) -> Result<(String, u16, String)> {
    let host = e.attrs.get("host").map(|h| h.trim_matches(['[', ']'])).unwrap_or("").to_owned();
    if e.kind != Kind::Server || host.is_empty() {
        return Err(ApiError::invalid(format!("у записи «{}» не указан адрес сервера", e.title)));
    }
    // База могла быть изменена в KeePassXC, поэтому значения проверяются и при использовании.
    if !is_safe_ssh_word(&host) || !is_safe_ssh_word(&e.username) {
        return Err(ApiError::invalid(format!("недопустимый адрес или пользователь в записи «{}»", e.title)));
    }
    let port = match e.attrs.get("port") {
        Some(p) => p.parse().map_err(|_| ApiError::invalid("неверный порт"))?,
        None => 22,
    };
    Ok((host, port, e.username.clone()))
}

pub fn target(vault: &Vault, id: Uuid) -> Result<Target> {
    let first = vault.entry(id)?;
    let (host, port, user) = hop(&first)?;
    let link = |e: &EntryView, name: &str| e.attrs.get(name).and_then(|v| v.parse::<Uuid>().ok());
    let mut keys: Vec<Uuid> = link(&first, "key").into_iter().collect();
    let (mut jumps, mut seen, mut next) = (vec![], vec![id], link(&first, "jump"));
    while let Some(j) = next {
        if seen.contains(&j) {
            return Err(ApiError::invalid("серверы ссылаются друг на друга по кругу в «через сервер»"));
        }
        seen.push(j);
        let e = vault.entry(j)?;
        let (h, p, u) = hop(&e)?;
        let h = if h.contains(':') { format!("[{h}]") } else { h };
        jumps.insert(0, if u.is_empty() { format!("{h}:{p}") } else { format!("{u}@{h}:{p}") });
        keys.extend(link(&e, "key").filter(|k| !keys.contains(k)).into_iter().collect::<Vec<_>>());
        next = link(&e, "jump");
    }
    Ok(Target { id, title: first.title, host, port, user, jumps, keys })
}

impl Target {
    /// Для терминала: промежуточные серверы системный ssh проходит сам.
    pub fn args(&self) -> Vec<String> {
        let mut a = if self.jumps.is_empty() { vec![] } else { vec!["-J".into(), self.jumps.join(",")] };
        a.extend(self.own_args());
        a
    }

    fn own_args(&self) -> Vec<String> {
        let mut a = vec!["-p".into(), self.port.to_string()];
        if !self.user.is_empty() {
            a.extend(["-l".into(), self.user.clone()]);
        }
        a.push("--".into());
        a.push(self.host.clone());
        a
    }
}

pub fn program(name: &str) -> PathBuf {
    if cfg!(windows) {
        // Сборка ssh из Git не умеет работать с named pipe агента.
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let p = PathBuf::from(root).join(r"System32\OpenSSH").join(format!("{name}.exe"));
        if p.exists() {
            return p;
        }
    }
    name.into()
}

/// Расшифрованный ключ из записи ssh_key.
pub fn load_key(vault: &Vault, id: Uuid) -> Result<(PrivateKey, String)> {
    let e = vault.entry(id)?;
    if e.kind != Kind::SshKey {
        return Err(ApiError::invalid("запись не является SSH-ключом"));
    }
    let text = vault.secret(id, arsenal_core::model::S_PRIVATE_KEY)?;
    let pass = vault.secret(id, "Password").ok();
    let key = arsenal_io::parse_key(&text, pass.as_ref().map(|p| p.as_str())).map_err(|e| match e {
        arsenal_io::Error::PasswordRequired => ApiError::invalid("ключ защищён парольной фразой, сохраните её в записи ключа"),
        e => e.into(),
    })?;
    Ok((key, e.title))
}

pub fn load_keys(vault: &Vault, ids: &[Uuid]) -> Result<Vec<(Uuid, PrivateKey, String)>> {
    ids.iter().map(|id| load_key(vault, *id).map(|(k, t)| (*id, k, t))).collect()
}

#[derive(Debug)]
pub struct Output {
    pub status: Option<i32>,
    pub text: String,
    pub truncated: bool,
    pub timed_out: bool,
}

pub struct ExecOptions {
    pub max_output: usize,
    pub timeout: Duration,
}

/// Выполняет команду на сервере. Ключи живут в отдельном агенте только на время команды.
pub async fn exec(
    target: &Target,
    keys: Vec<(Uuid, PrivateKey, String)>,
    command: &str,
    stdin: Option<&[u8]>,
    o: &ExecOptions,
) -> Result<Output> {
    exec_as(target, keys, None, command, stdin, o).await
}

/// `only` — публичная часть единственного ключа, который предлагается самому серверу.
/// Промежуточным серверам доступны все ключи.
pub async fn exec_as(
    target: &Target,
    keys: Vec<(Uuid, PrivateKey, String)>,
    only: Option<&str>,
    command: &str,
    stdin: Option<&[u8]>,
    o: &ExecOptions,
) -> Result<Output> {
    let name = format!("x{}", &Uuid::new_v4().simple().to_string()[..16]);
    let agent = Agent::start(&ipc::endpoint(&name)?)?;
    fill(&agent.ring, keys, o.timeout + Duration::from_secs(30))?;

    let (mut cmd, _files) = base_command(target, agent.endpoint(), only)?;
    cmd.args(target.own_args()).arg(command);
    run(cmd, stdin, o).await
}

/// То же с паролем: его вводит `askpass`. Промежуточные серверы пароль не запрашивают и не получают.
pub async fn exec_with_password(
    target: &Target,
    agent: &str,
    env: &[(&str, std::ffi::OsString)],
    command: &str,
    stdin: &[u8],
    o: &ExecOptions,
) -> Result<Output> {
    let (mut cmd, _files) = base_command(target, agent, None)?;
    for opt in ["BatchMode=no", "PreferredAuthentications=publickey,password,keyboard-interactive", "NumberOfPasswordPrompts=1"] {
        cmd.args(["-o", opt]);
    }
    cmd.envs(env.iter().map(|(k, v)| (k, v))).args(target.own_args()).arg(command);
    run(cmd, Some(stdin), o).await
}

/// Общие параметры неинтерактивного ssh. Незнакомый сервер всегда отклоняется:
/// его ключ владелец подтверждает отдельно (ssh.trust_host).
const OPTIONS: &str = "Host *
    StrictHostKeyChecking yes
    BatchMode yes
    PreferredAuthentications publickey
    ConnectTimeout 10
    IdentityFile none
    ForwardAgent no
    ClearAllForwardings yes
    ServerAliveInterval 5
    ServerAliveCountMax 3
";

fn proxy_command(config: &str, hop: usize) -> String {
    // Знак % в ProxyCommand служебный. Кавычки нужны для путей с пробелами.
    let path = |p: &str| format!("\"{}\"", p.replace('%', "%%"));
    format!("{} -F {} -W [%h]:%p arsenal-hop-{hop}", path(&program("ssh").to_string_lossy()), path(config))
}

/// Команда с собственным файлом настроек. Пользовательский ~/.ssh/config не читается: в нём могут быть
/// ProxyCommand и другие ключи. Параметр -J не подходит: он не передаёт промежуточному ssh строгие параметры.
/// Папка с файлами должна жить, пока работает команда.
fn base_command(target: &Target, agent: &str, only: Option<&str>) -> Result<(Command, tempfile::TempDir)> {
    let dir = tempfile::Builder::new().prefix("arsenal-ssh-").tempdir()?;
    let config = dir.path().join("config");
    let name = config.to_string_lossy().into_owned();
    let mut text = String::new();
    for (n, jump) in target.jumps.iter().enumerate() {
        let (address, port) = jump.rsplit_once(':').unwrap_or((jump, "22"));
        let (user, host) = address.rsplit_once('@').unwrap_or(("", address));
        let host = host.trim_matches(['[', ']']).replace('%', "%%");
        text += &format!("Host arsenal-hop-{n}\n    HostName {host}\n    Port {port}\n");
        if !user.is_empty() {
            text += &format!("    User {user}\n");
        }
        if n > 0 {
            text += &format!("    ProxyCommand {}\n", proxy_command(&name, n - 1));
        }
    }
    std::fs::write(&config, text + OPTIONS)?;

    let mut cmd = Command::new(program("ssh"));
    cmd.arg("-F").arg(&config).arg("-T").env("SSH_AUTH_SOCK", agent);
    if let Some(last) = target.jumps.len().checked_sub(1) {
        cmd.args(["-o", &format!("ProxyCommand={}", proxy_command(&name, last))]);
    }
    if let Some(public) = only {
        let file = dir.path().join("only.pub");
        std::fs::write(&file, format!("{}\n", public.trim()))?;
        cmd.args(["-o", "IdentitiesOnly=yes", "-i", &file.to_string_lossy().replace('%', "%%")]);
    }
    Ok((cmd, dir))
}

fn fill(ring: &KeyRing, keys: Vec<(Uuid, PrivateKey, String)>, ttl: Duration) -> Result<()> {
    for (id, key, title) in keys {
        ring.add(id, key, &title, ttl)?;
    }
    Ok(())
}

pub async fn run(mut cmd: Command, stdin: Option<&[u8]>, o: &ExecOptions) -> Result<Output> {
    cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let mut child = cmd.spawn().map_err(|e| ApiError::new("io", format!("не удалось запустить программу: {e}")))?;
    let (mut out, mut err) = (child.stdout.take().expect("канал"), child.stderr.take().expect("канал"));
    let input = child.stdin.take();

    // Буферы снаружи будущего: при таймауте уже полученный вывод сохраняется.
    let (mut a, mut b) = (Vec::new(), Vec::new());
    let max = o.max_output;
    let work = async {
        let feed = async {
            if let (Some(mut pipe), Some(data)) = (input, stdin) {
                // Программа могла завершиться раньше, чем прочитала ввод.
                let _ = pipe.write_all(data).await;
            }
        };
        let read = async {
            let (mut x, mut y) = (true, true);
            // Чтение прекращается сразу при превышении предела, иначе команда зависла бы на полном канале.
            while (x || y) && a.len() + b.len() <= max {
                tokio::select! {
                    n = out.read_buf(&mut a), if x => x = n? > 0,
                    n = err.read_buf(&mut b), if y => y = n? > 0,
                }
            }
            Ok::<_, std::io::Error>(())
        };
        tokio::join!(feed, read).1
    };
    let timed_out = match tokio::time::timeout(o.timeout, work).await {
        Ok(r) => {
            r?;
            false
        }
        Err(_) => true,
    };
    let mut bytes = a;
    if !b.is_empty() {
        if !bytes.is_empty() && !bytes.ends_with(b"\n") {
            bytes.push(b'\n');
        }
        bytes.extend(b);
    }
    let truncated = bytes.len() > o.max_output;
    let status = if timed_out || truncated {
        let _ = child.kill().await;
        None
    } else {
        tokio::time::timeout(Duration::from_secs(5), child.wait()).await.ok().and_then(|s| s.ok()?.code())
    };
    // Обрезка выполняется после маскирования (см. app), иначе половина секрета могла бы пройти.
    Ok(Output { status, text: String::from_utf8_lossy(&bytes).into_owned(), truncated, timed_out })
}

pub async fn online(host: &str, port: u16) -> Option<u64> {
    let start = std::time::Instant::now();
    let connect = tokio::net::TcpStream::connect((host, port));
    tokio::time::timeout(Duration::from_secs(3), connect).await.ok()?.ok()?;
    Some(start.elapsed().as_millis() as u64)
}

/// Команда для authorized_keys: ключ передаётся через stdin, а не подставляется в оболочку.
pub const INSTALL_KEY: &str = "umask 077 && mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && IFS= read -r k && \
    { grep -qxF -- \"$k\" ~/.ssh/authorized_keys || \
    { { [ ! -s ~/.ssh/authorized_keys ] || [ -z \"$(tail -c 1 ~/.ssh/authorized_keys)\" ] || echo >> ~/.ssh/authorized_keys; } && \
    printf '%s\\n' \"$k\" >> ~/.ssh/authorized_keys; }; }";

/// Удаляет строку по телу ключа. Пишет через временный файл и не оставляет список пустым.
pub const REMOVE_KEY: &str = "umask 077 && IFS= read -r b && [ -n \"$b\" ] && f=~/.ssh/authorized_keys && t=$(mktemp ~/.ssh/ak.XXXXXX) && \
    { grep -vF -- \"$b\" \"$f\" > \"$t\"; [ -s \"$t\" ] || { rm -f \"$t\"; echo 'ключ единственный, удаление отменено' >&2; exit 1; }; } && \
    cat \"$t\" > \"$f\" && rm -f \"$t\"";

const BEGIN: &str = "# >>> arsenal (создано автоматически, не изменяйте этот блок)";
const END: &str = "# <<< arsenal";

/// Блок для ~/.ssh/config.
pub fn config_block(targets: &[Target], agent: &str) -> String {
    let mut out = format!("{BEGIN}\n");
    let mut used: Vec<String> = vec![];
    for t in targets {
        let mut alias = arsenal_io::ssh_alias(&t.title);
        if alias.is_empty() || alias.starts_with('-') {
            alias = format!("host{alias}");
        }
        let base = alias.clone();
        let mut n = 2;
        while used.contains(&alias) {
            alias = format!("{base}-{n}");
            n += 1;
        }
        used.push(alias.clone());
        out += &format!("Host {alias}\n    HostName {}\n    Port {}\n", t.host, t.port);
        if !t.user.is_empty() {
            out += &format!("    User {}\n", t.user);
        }
        if !t.jumps.is_empty() {
            out += &format!("    ProxyJump {}\n", t.jumps.join(","));
        }
        if !t.keys.is_empty() {
            out += &format!("    IdentityAgent \"{agent}\"\n");
        }
    }
    // Общие параметры пользователя в начале файла не должны попасть в последний Host.
    out + "Host *\n" + END + "\n"
}

/// Заменяет только собственный блок, остальное содержимое файла не меняется.
pub fn merge_config(current: &str, block: &str) -> Result<String> {
    let (b, e) = (current.find(BEGIN), current.find(END));
    match (b, e) {
        (Some(b), Some(e)) if b < e => {
            let rest = current[e + END.len()..].strip_prefix("\r\n").or(current[e + END.len()..].strip_prefix('\n'));
            Ok(format!("{}{block}{}", &current[..b], rest.unwrap_or(&current[e + END.len()..])))
        }
        (None, None) => {
            // Наш блок идёт первым: в ssh_config побеждает первое найденное значение,
            // а `Host *` пользователя в начале файла не должен попасть внутрь блока.
            Ok(if current.is_empty() { block.to_owned() } else { format!("{block}\n{current}") })
        }
        _ => Err(ApiError::invalid("блок Arsenal в ~/.ssh/config повреждён, исправьте его вручную")),
    }
}

pub fn secret_values(vault: &Vault) -> Vec<Zeroizing<String>> {
    vault.entries().iter().flat_map(|e| e.secrets.iter().filter_map(|s| vault.secret(e.id, s).ok()).collect::<Vec<_>>()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(title: &str) -> Target {
        Target {
            id: Uuid::nil(),
            title: title.into(),
            host: "h".into(),
            port: 22,
            user: "u".into(),
            jumps: vec!["a@b:22".into()],
            keys: vec![Uuid::nil()],
        }
    }

    #[test]
    fn config_is_idempotent_and_keeps_user_text() {
        let block = config_block(&[t("web 1"), t("web-1"), t("x\n  ProxyCommand evil")], "/tmp/a");
        assert!(block.contains("Host web-1\n") && block.contains("Host web-1-2\n"));
        assert!(!block.lines().any(|l| l.trim_start().starts_with("ProxyCommand")));
        let user = "Host *\n  User me\n";
        let once = merge_config(user, &block).unwrap();
        assert!(once.ends_with(user));
        assert_eq!(merge_config(&once, &block).unwrap(), once);
        assert!(config_block(&[t("Почта прод")], "").contains("Host Pochta-prod\n"));
        let empty = config_block(&[], "");
        assert!(merge_config(&once, &empty).unwrap().ends_with(user));
        assert!(merge_config(BEGIN, &block).is_err());
    }
}
