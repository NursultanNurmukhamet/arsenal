//! Быстрая разблокировка (3.6.3).
//!
//! Пароль лежит в файле, зашифрованном ключом, который выдаёт система. В Windows ключ получается из подписи
//! Windows Hello, в macOS выдаётся чипом Secure Enclave после Touch ID или пароля Mac, в Linux лежит в Secret Service
//! (там привязки к биометрии нет, поэтому функция по умолчанию выключена).

use std::{
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use rand::Rng;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Result, text};

const SALT: usize = 32;
const NONCE: usize = 24;

pub struct QuickUnlock {
    dir: PathBuf,
    checked: Mutex<Option<(Instant, Option<String>)>>,
}

impl QuickUnlock {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir, checked: Mutex::new(None) }
    }

    fn id(vault: &Path) -> String {
        let digest = Sha256::digest(vault.as_os_str().as_encoded_bytes());
        digest[..16].iter().map(|b| format!("{b:02x}")).collect()
    }

    fn file(&self, vault: &Path) -> PathBuf {
        self.dir.join(format!("{}.bin", Self::id(vault)))
    }

    /// Данные системного ключа, если система хранит их не у себя (macOS).
    fn key_file(&self, vault: &Path) -> PathBuf {
        self.dir.join(format!("{}.key", Self::id(vault)))
    }

    /// Причина недоступности или `None`.
    pub fn problem(&self) -> Option<String> {
        // Состояние спрашивают часто, а проверка обращается к системной службе.
        let mut g = self.checked.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, p)) = g.as_ref().filter(|(t, _)| t.elapsed() < Duration::from_secs(60)) {
            return p.clone();
        }
        let p = on_thread(imp::problem).unwrap_or_else(Some);
        *g = Some((Instant::now(), p.clone()));
        p
    }

    pub fn exists(&self, vault: &Path) -> bool {
        self.file(vault).exists()
    }

    pub fn store(&self, vault: &Path, secret: &[u8]) -> Result<()> {
        let mut salt = [0u8; SALT];
        rand::rng().fill_bytes(&mut salt);
        let (id, key) = (Self::id(vault), self.key_file(vault));
        std::fs::create_dir_all(&self.dir).map_err(text)?;
        let root = on_thread(move || imp::create(&id, &salt, &key))??;
        let data = seal(&root, &salt, secret)?;
        write_private(&self.file(vault), &data).map_err(text)
    }

    pub fn load(&self, vault: &Path) -> Result<Zeroizing<Vec<u8>>> {
        let data = std::fs::read(self.file(vault)).map_err(|_| "быстрая разблокировка не настроена".to_owned())?;
        let salt: [u8; SALT] = data.get(..SALT).and_then(|s| s.try_into().ok()).ok_or("файл повреждён")?;
        let (id, key) = (Self::id(vault), self.key_file(vault));
        let root = on_thread(move || imp::load(&id, &salt, &key))??;
        open(&root, &data)
    }

    pub fn delete(&self, vault: &Path) {
        let _ = std::fs::remove_file(self.key_file(vault));
        if std::fs::remove_file(self.file(vault)).is_ok() {
            let id = Self::id(vault);
            let _ = on_thread(move || imp::delete(&id));
        }
    }
}

/// Системные вызовы блокируют поток и не должны выполняться внутри среды tokio.
fn on_thread<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T> {
    std::thread::spawn(f).join().map_err(|_| "внутренняя ошибка системного хранилища".to_owned())
}

fn cipher(root: &[u8], salt: &[u8]) -> XChaCha20Poly1305 {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), root).expand(b"arsenal quick unlock v1", key.as_mut()).expect("длина допустима");
    XChaCha20Poly1305::new_from_slice(key.as_ref()).expect("ключ 32 байта")
}

fn seal(root: &[u8], salt: &[u8; SALT], secret: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE];
    rand::rng().fill_bytes(&mut nonce);
    let ct = cipher(root, salt).encrypt(&XNonce::from(nonce), Payload { msg: secret, aad: salt }).map_err(text)?;
    Ok([salt.as_slice(), &nonce, &ct].concat())
}

fn open(root: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let broken = || "данные быстрой разблокировки не подходят, введите мастер-пароль".to_owned();
    let (salt, rest) = data.split_at_checked(SALT).ok_or_else(broken)?;
    let (nonce, ct) = rest.split_at_checked(NONCE).ok_or_else(broken)?;
    let nonce: [u8; NONCE] = nonce.try_into().map_err(|_| broken())?;
    let plain = cipher(root, salt).decrypt(&XNonce::from(nonce), Payload { msg: ct, aad: salt });
    plain.map(Zeroizing::new).map_err(|_| broken())
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

type Root = Zeroizing<Vec<u8>>;

#[cfg(windows)]
mod imp {
    use windows::{
        Security::{
            Credentials::{KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus},
            Cryptography::CryptographicBuffer,
        },
        core::{Array, HSTRING},
    };
    use zeroize::Zeroizing;

    use super::Root;
    use crate::{Result, text};

    fn name(id: &str) -> HSTRING {
        HSTRING::from(format!("Arsenal {id}"))
    }

    pub fn problem() -> Option<String> {
        let ok = KeyCredentialManager::IsSupportedAsync().and_then(|o| o.join()).unwrap_or(false);
        (!ok).then(|| "Windows Hello не настроен на этом компьютере".to_owned())
    }

    /// Подпись RSA PKCS#1 v1.5 детерминирована, поэтому одно и то же обращение всегда даёт один ключ.
    fn sign(key: &KeyCredential, salt: &[u8]) -> Result<Root> {
        let buffer = CryptographicBuffer::CreateFromByteArray(salt).map_err(text)?;
        let r = key.RequestSignAsync(&buffer).and_then(|o| o.join()).map_err(text)?;
        if r.Status().map_err(text)? != KeyCredentialStatus::Success {
            return Err("вход через Windows Hello отменён".into());
        }
        let mut out = Array::<u8>::new();
        CryptographicBuffer::CopyToByteArray(&r.Result().map_err(text)?, &mut out).map_err(text)?;
        Ok(Zeroizing::new(out.to_vec()))
    }

    pub fn create(id: &str, salt: &[u8], _key: &std::path::Path) -> Result<Root> {
        let op = KeyCredentialManager::RequestCreateAsync(&name(id), KeyCredentialCreationOption::ReplaceExisting);
        let r = op.and_then(|o| o.join()).map_err(text)?;
        if r.Status().map_err(text)? != KeyCredentialStatus::Success {
            return Err("Windows Hello не создал ключ".into());
        }
        sign(&r.Credential().map_err(text)?, salt)
    }

    pub fn load(id: &str, salt: &[u8], _key: &std::path::Path) -> Result<Root> {
        let r = KeyCredentialManager::OpenAsync(&name(id)).and_then(|o| o.join()).map_err(text)?;
        if r.Status().map_err(text)? != KeyCredentialStatus::Success {
            return Err("ключ Windows Hello не найден".into());
        }
        sign(&r.Credential().map_err(text)?, salt)
    }

    pub fn delete(id: &str) {
        let _ = KeyCredentialManager::DeleteAsync(&name(id)).and_then(|o| o.join());
    }
}

#[cfg(target_os = "macos")]
mod imp {
    //! Ключ живёт в Secure Enclave (`macos/enclave.swift`). Keychain не нужен, поэтому подпись сборки не требуется.
    //! В файле рядом лежат ключ чипа в зашифрованном виде (расшифровать его может только этот чип) и одноразовый
    //! открытый ключ. Секрет из них получается только после Touch ID или пароля Mac.

    use std::path::Path;

    use zeroize::Zeroizing;

    use super::{Root, write_private};
    use crate::{Result, text};

    const SECRET: usize = 32;
    /// Несжатая точка P-256.
    const PEER: usize = 65;
    const KEY_MAX: usize = 4096;

    unsafe extern "C" {
        fn arsenal_enclave_problem() -> i32;
        fn arsenal_enclave_create(
            key: *mut u8,
            key_cap: usize,
            key_len: *mut usize,
            peer: *mut u8,
            peer_cap: usize,
            peer_len: *mut usize,
            secret: *mut u8,
            secret_cap: usize,
            secret_len: *mut usize,
        ) -> i32;
        fn arsenal_enclave_load(
            key: *const u8,
            key_len: usize,
            peer: *const u8,
            peer_len: usize,
            secret: *mut u8,
            secret_cap: usize,
            secret_len: *mut usize,
        ) -> i32;
    }

    fn error(code: i32) -> String {
        match code {
            1 => "вход по Touch ID отменён",
            2 => "Touch ID и пароль Mac недоступны на этом компьютере",
            _ => "ключ быстрой разблокировки не подошёл, введите мастер-пароль и включите её заново",
        }
        .to_owned()
    }

    pub fn problem() -> Option<String> {
        // SAFETY: функция без аргументов, возвращает код.
        let code = unsafe { arsenal_enclave_problem() };
        (code != 0).then(|| error(2))
    }

    pub fn create(_id: &str, _salt: &[u8], file: &Path) -> Result<Root> {
        let (mut key, mut peer) = (vec![0u8; KEY_MAX], [0u8; PEER]);
        let mut secret = Zeroizing::new(vec![0u8; SECRET]);
        let (mut key_len, mut peer_len, mut secret_len) = (0usize, 0usize, 0usize);
        // SAFETY: каждый указатель ведёт в буфер указанной длины, длины записываются в живые переменные.
        let code = unsafe {
            arsenal_enclave_create(
                key.as_mut_ptr(),
                key.len(),
                &mut key_len,
                peer.as_mut_ptr(),
                peer.len(),
                &mut peer_len,
                secret.as_mut_ptr(),
                secret.len(),
                &mut secret_len,
            )
        };
        if code != 0 || peer_len != PEER || secret_len != SECRET || key_len == 0 || key_len > KEY_MAX {
            return Err(if code == 2 { error(2) } else { "Secure Enclave не создал ключ".into() });
        }
        write_private(file, &[peer.as_slice(), &key[..key_len]].concat()).map_err(text)?;
        Ok(secret)
    }

    pub fn load(_id: &str, _salt: &[u8], file: &Path) -> Result<Root> {
        let data = std::fs::read(file).map_err(|_| "быстрая разблокировка не настроена".to_owned())?;
        let (peer, key) =
            data.split_at_checked(PEER).filter(|(_, k)| !k.is_empty() && k.len() <= KEY_MAX).ok_or("файл повреждён")?;
        let mut secret = Zeroizing::new(vec![0u8; SECRET]);
        let mut secret_len = 0usize;
        // SAFETY: указатели ведут в срезы указанной длины, длина секрета записывается в живую переменную.
        let code = unsafe {
            arsenal_enclave_load(
                key.as_ptr(),
                key.len(),
                peer.as_ptr(),
                peer.len(),
                secret.as_mut_ptr(),
                secret.len(),
                &mut secret_len,
            )
        };
        if code != 0 || secret_len != SECRET {
            return Err(error(if code == 0 { 3 } else { code }));
        }
        Ok(secret)
    }

    /// Ключ чипа нигде, кроме файла, не хранится: файл удаляет вызывающий.
    pub fn delete(_id: &str) {}
}

#[cfg(all(unix, not(target_os = "macos")))]
mod imp {
    use std::collections::HashMap;

    use rand::Rng;
    use secret_service::{EncryptionType, blocking::SecretService};
    use zeroize::Zeroizing;

    use super::Root;
    use crate::{Result, text};

    fn connect() -> Result<SecretService<'static>> {
        SecretService::connect(EncryptionType::Dh).map_err(|e| format!("служба паролей (Secret Service) недоступна: {e}"))
    }

    fn attrs(id: &str) -> HashMap<&str, &str> {
        HashMap::from([("application", "kz.arsenal.desktop"), ("vault", id)])
    }

    pub fn problem() -> Option<String> {
        connect().and_then(|s| s.get_default_collection().map(drop).map_err(text)).err()
    }

    pub fn create(id: &str, _salt: &[u8], _key: &std::path::Path) -> Result<Root> {
        let mut root = Zeroizing::new(vec![0u8; 32]);
        rand::rng().fill_bytes(&mut root);
        let s = connect()?;
        let c = s.get_default_collection().map_err(text)?;
        if c.is_locked().map_err(text)? {
            c.unlock().map_err(text)?;
        }
        c.create_item("Arsenal: быстрая разблокировка", attrs(id), &root, true, "application/octet-stream").map_err(text)?;
        Ok(root)
    }

    pub fn load(id: &str, _salt: &[u8], _key: &std::path::Path) -> Result<Root> {
        let s = connect()?;
        let found = s.search_items(attrs(id)).map_err(text)?;
        let item = found.unlocked.first().or(found.locked.first()).ok_or("ключ не найден в службе паролей")?;
        if item.is_locked().map_err(text)? {
            item.unlock().map_err(text)?;
        }
        item.get_secret().map(Zeroizing::new).map_err(text)
    }

    pub fn delete(id: &str) {
        let Ok(s) = connect() else { return };
        let Ok(found) = s.search_items(attrs(id)) else { return };
        for i in found.unlocked.iter().chain(&found.locked) {
            let _ = i.delete();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealing() {
        let data = seal(b"root key", &[7; SALT], b"secret").unwrap();
        assert_eq!(open(b"root key", &data).unwrap().as_slice(), b"secret");
        assert!(open(b"other key", &data).is_err());
        let mut bad = data.clone();
        bad[0] ^= 1;
        assert!(open(b"root key", &bad).is_err());
        assert!(open(b"root key", &data[..10]).is_err());
    }

    /// Только на Mac с Secure Enclave. Создание ключа подтверждения не просит, чтение просит, поэтому его здесь нет.
    #[cfg(target_os = "macos")]
    #[test]
    fn secure_enclave_key() {
        if std::env::var_os("ARSENAL_SECURE_ENCLAVE").is_none() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let q = QuickUnlock::new(dir.path().to_path_buf());
        let vault = Path::new("/tmp/x.kdbx");
        assert_eq!(q.problem(), None);
        q.store(vault, b"master").unwrap();
        assert!(q.exists(vault) && q.key_file(vault).metadata().unwrap().len() > 65);
        // Секрета в файлах нет.
        for f in [q.file(vault), q.key_file(vault)] {
            assert!(!std::fs::read(f).unwrap().windows(6).any(|w| w == b"master"));
        }
        q.delete(vault);
        assert!(!q.exists(vault) && !q.key_file(vault).exists() && q.load(vault).is_err());
    }

    /// Нужна работающая служба паролей (gnome-keyring в контейнере, см. dev/desktop-test.sh).
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn secret_service_roundtrip() {
        if std::env::var_os("ARSENAL_SECRET_SERVICE").is_none() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let q = QuickUnlock::new(dir.path().to_path_buf());
        let vault = Path::new("/tmp/x.kdbx");
        assert_eq!(q.problem(), None);
        q.store(vault, b"master").unwrap();
        assert!(q.exists(vault));
        assert_eq!(q.load(vault).unwrap().as_slice(), b"master");
        q.delete(vault);
        assert!(!q.exists(vault) && q.load(vault).is_err());
    }
}
