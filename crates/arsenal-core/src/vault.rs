//! Файл хранилища KDBX4: открытие, атомарная запись, резервные копии.

use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use argon2::Version;
use keepass::{
    CURRENT_TARGET_DATABASE_VERSION, Database, DatabaseKey, DatabaseVersion,
    config::{DatabaseConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig},
    db::DatabaseOpenError,
};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

const MIB: u64 = 1024 * 1024;

/// Параметры Argon2id. Значения ниже минимума из ТЗ (3.1.1) отклоняются.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_mib: u64,
    pub iterations: u64,
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self { memory_mib: 64, iterations: 3, parallelism: 4 }
    }
}

impl KdfParams {
    fn to_config(self) -> Result<KdfConfig> {
        if self.memory_mib < 64 || self.iterations < 3 || self.parallelism == 0 {
            return Err(Error::Invalid("KDF: минимум 64 МБ памяти и 3 итерации".into()));
        }
        // Верхние границы не дают случайно создать базу, которую нельзя открыть.
        if self.memory_mib > 4096 || self.iterations > 1000 || self.parallelism > 64 {
            return Err(Error::Invalid("KDF: слишком большие параметры".into()));
        }
        Ok(KdfConfig::Argon2id {
            iterations: self.iterations,
            memory: self.memory_mib * MIB,
            parallelism: self.parallelism,
            version: Version::Version13,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Cipher {
    #[default]
    Aes256,
    ChaCha20,
}

#[derive(Debug, Clone)]
pub struct VaultOptions {
    pub kdf: KdfParams,
    pub cipher: Cipher,
    /// Сколько предыдущих версий файла хранить.
    pub backups: usize,
}

impl Default for VaultOptions {
    fn default() -> Self {
        Self { kdf: KdfParams::default(), cipher: Cipher::default(), backups: 10 }
    }
}

pub struct Vault {
    path: PathBuf,
    pub(crate) db: Database,
    key: DatabaseKey,
    backups: usize,
    /// Хеш файла на диске при последнем чтении или записи.
    disk_hash: [u8; 32],
    /// Держит блокировку, пока хранилище открыто.
    _lock: File,
}

/// Сколько займёт разблокировка с такими параметрами Argon2id на этом компьютере.
/// Пустая база сохраняется в память тем же кодом, что и настоящая: так замер честный.
pub fn benchmark_kdf(kdf: KdfParams) -> Result<std::time::Duration> {
    let mut config = DatabaseConfig::default();
    config.kdf_config = kdf.to_config()?;
    let db = Database::with_config(config);
    let started = std::time::Instant::now();
    db.save(&mut Vec::new(), DatabaseKey::new().with_password("benchmark")).map_err(|e| Error::Verify(e.to_string()))?;
    Ok(started.elapsed())
}

/// Новый ключевой файл в формате XML 2.0, как у KeePassXC и KeePass: 256 случайных бит и контрольная сумма.
pub fn generate_keyfile() -> Vec<u8> {
    use rand::Rng;
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(&mut *key);
    let hex: zeroize::Zeroizing<String> = zeroize::Zeroizing::new(key.iter().map(|b| format!("{b:02X}")).collect());
    let groups: Vec<&str> = (0..8).map(|i| &hex[i * 8..i * 8 + 8]).collect();
    let check: String = Sha256::digest(*key)[..4].iter().map(|b| format!("{b:02X}")).collect();
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<KeyFile>\n    <Meta>\n        <Version>2.0</Version>\n    </Meta>\n    <Key>\n        <Data Hash=\"{check}\">\n            {}\n            {}\n        </Data>\n    </Key>\n</KeyFile>\n",
        groups[..4].join(" "),
        groups[4..].join(" "),
    )
    .into_bytes()
}

fn build_key(password: &str, keyfile: Option<&[u8]>) -> Result<DatabaseKey> {
    if password.is_empty() {
        return Err(Error::EmptyPassword);
    }
    let mut key = DatabaseKey::new().with_password(password);
    if let Some(mut bytes) = keyfile {
        key = key.with_keyfile(&mut bytes)?;
    }
    Ok(key)
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

fn acquire_lock(path: &Path) -> Result<File> {
    let file = OpenOptions::new().create(true).truncate(false).write(true).open(sibling(path, ".lock"))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => Err(Error::Locked),
        Err(fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

fn check_header(bytes: &[u8]) -> Result<()> {
    use crate::header::{HeaderError, VAULT, check};
    check(bytes, &VAULT).map_err(|e| {
        Error::Format(
            match e {
                HeaderError::Bad => "заголовок файла",
                HeaderError::Heavy => "слишком тяжёлые параметры шифрования",
                HeaderError::Version => "версия формата",
            }
            .into(),
        )
    })
}

fn map_open(e: DatabaseOpenError) -> Error {
    match e {
        DatabaseOpenError::Key(_) => Error::WrongKey,
        DatabaseOpenError::Io(e) => Error::Io(e),
        other => Error::Format(other.to_string()),
    }
}

impl Vault {
    pub fn create(path: &Path, password: &str, keyfile: Option<&[u8]>, opts: &VaultOptions) -> Result<Self> {
        let key = build_key(password, keyfile)?;
        let mut config = DatabaseConfig::default();
        config.kdf_config = opts.kdf.to_config()?;
        config.outer_cipher_config = match opts.cipher {
            Cipher::Aes256 => OuterCipherConfig::AES256,
            Cipher::ChaCha20 => OuterCipherConfig::ChaCha20,
        };
        let lock = acquire_lock(path)?;
        if path.exists() {
            return Err(Error::AlreadyExists(path.display().to_string()));
        }
        let mut db = Database::with_config(config);
        db.meta.generator = Some("Arsenal".into());
        let name = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        db.root_mut().name = name.clone();
        db.meta.database_name = Some(name);
        db.meta.recyclebin_enabled = Some(true);

        let mut vault = Self { path: path.to_path_buf(), db, key, backups: opts.backups, disk_hash: [0; 32], _lock: lock };
        let bytes = vault.serialize(&vault.key)?;
        vault.write_atomic(&bytes)?;
        Ok(vault)
    }

    pub fn open(path: &Path, password: &str, keyfile: Option<&[u8]>, backups: usize) -> Result<Self> {
        let key = build_key(password, keyfile)?;
        let bytes = fs::read(path)?;
        let lock = acquire_lock(path)?;
        // Файл мог прийти из синхронизации: параметры KDF проверяются до того, как под них выделится память.
        check_header(&bytes)?;
        let mut db = Database::parse(&bytes, key.clone()).map_err(map_open)?;
        match db.config.version {
            // Старый формат записывать нельзя. Файл на диске не меняется до первого сохранения,
            // а оригинал остаётся в резервных копиях.
            DatabaseVersion::KDB3(_) => {
                db.config.version = CURRENT_TARGET_DATABASE_VERSION;
                db.config.inner_cipher_config = InnerCipherConfig::ChaCha20;
                db.config.kdf_config = KdfParams::default().to_config()?;
            }
            DatabaseVersion::KDB4(_) => db.upgrade().map_err(|e| Error::Format(e.to_string()))?,
            _ => return Err(Error::Format("формат KeePass 1 (.kdb) можно только импортировать".into())),
        }
        Ok(Self { path: path.to_path_buf(), db, key, backups, disk_hash: Sha256::digest(&bytes).into(), _lock: lock })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn database(&self) -> &Database {
        &self.db
    }

    pub fn database_mut(&mut self) -> &mut Database {
        &mut self.db
    }

    /// Читает другой файл тем же ключом (копия из Syncthing, резервная копия).
    pub fn read_with_same_key(&self, path: &Path) -> Result<Database> {
        Database::parse(&fs::read(path)?, self.key.clone()).map_err(map_open)
    }

    pub fn verify_password(&self, password: &str, keyfile: Option<&[u8]>) -> bool {
        build_key(password, keyfile).is_ok_and(|k| k == self.key)
    }

    /// Сохраняет хранилище: проверка, резервная копия, атомарная замена.
    pub fn save(&mut self) -> Result<()> {
        let bytes = self.serialize(&self.key)?;
        self.replace_on_disk(&bytes)
    }

    /// Новый ключ вступает в силу, только если файл успешно записан.
    pub fn change_password(&mut self, password: &str, keyfile: Option<&[u8]>) -> Result<()> {
        let key = build_key(password, keyfile)?;
        let bytes = self.serialize(&key)?;
        self.replace_on_disk(&bytes)?;
        self.key = key;
        Ok(())
    }

    pub fn change_kdf(&mut self, kdf: KdfParams) -> Result<()> {
        let old = std::mem::replace(&mut self.db.config.kdf_config, kdf.to_config()?);
        self.save().inspect_err(|_| self.db.config.kdf_config = old)
    }

    fn serialize(&self, key: &DatabaseKey) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.db.save(&mut out, key.clone()).map_err(|e| Error::Verify(e.to_string()))?;
        // Запись KDBX4 в keepass-rs экспериментальная: читаем результат обратно до замены файла.
        let copy = Database::parse(&out, key.clone()).map_err(|e| Error::Verify(e.to_string()))?;
        verify_same(&self.db, &copy)?;
        Ok(out)
    }

    fn replace_on_disk(&mut self, bytes: &[u8]) -> Result<()> {
        let current = fs::read(&self.path)?;
        if <[u8; 32]>::from(Sha256::digest(&current)) != self.disk_hash {
            return Err(Error::ChangedOnDisk);
        }
        self.backup(&current)?;
        self.write_atomic(bytes)
    }

    fn write_atomic(&mut self, bytes: &[u8]) -> Result<()> {
        write_file_atomic(&self.path, bytes)?;
        self.disk_hash = Sha256::digest(bytes).into();
        Ok(())
    }

    pub fn backup_dir(&self) -> PathBuf {
        sibling(&self.path, ".backups")
    }

    /// Резервные копии от новых к старым.
    pub fn list_backups(&self) -> Result<Vec<PathBuf>> {
        let dir = self.backup_dir();
        if !dir.exists() {
            return Ok(vec![]);
        }
        let mut files: Vec<PathBuf> = fs::read_dir(dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|e| e == "kdbx"))
            .collect();
        files.sort();
        files.reverse();
        Ok(files)
    }

    fn backup(&self, current: &[u8]) -> Result<()> {
        if self.backups == 0 {
            return Ok(());
        }
        let dir = self.backup_dir();
        fs::create_dir_all(&dir)?;
        let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%S%6fZ");
        write_file_atomic(&dir.join(format!("{stamp}.kdbx")), current)?;
        for old in self.list_backups()?.into_iter().skip(self.backups) {
            fs::remove_file(old)?;
        }
        Ok(())
    }
}

/// Временный файл в той же папке, fsync, затем переименование.
/// Символическая ссылка сохраняется: заменяется файл, на который она указывает.
pub fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let real = match fs::symlink_metadata(path) {
        Ok(m) if m.is_symlink() => Some(fs::canonicalize(path)?),
        _ => None,
    };
    let path = real.as_deref().unwrap_or(path);
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    // tempfile создаёт файл с правами 0600 на Unix.
    let mut tmp = tempfile::Builder::new().prefix(".arsenal-").tempfile_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| Error::Io(e.error))?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// Сравнивает содержимое, которое нельзя терять: группы, поля, вложения, историю.
fn verify_same(a: &Database, b: &Database) -> Result<()> {
    let fail = |what: &str| Err(Error::Verify(format!("не совпадает: {what}")));
    if a.num_groups() != b.num_groups() {
        return fail("число групп");
    }
    if a.num_entries() != b.num_entries() {
        return fail("число записей");
    }
    for g in a.iter_all_groups() {
        let Some(h) = b.group(g.id()) else { return fail("группа") };
        if g.name != h.name || g.parent().map(|p| p.id()) != h.parent().map(|p| p.id()) {
            return fail("группа");
        }
    }
    for e in a.iter_all_entries() {
        let Some(f) = b.entry(e.id()) else { return fail("запись") };
        if e.fields != f.fields || e.tags != f.tags || e.custom_data != f.custom_data {
            return fail("поля записи");
        }
        if e.parent().id() != f.parent().id() {
            return fail("группа записи");
        }
        if e.attachments().count() != f.attachments().count() {
            return fail("число вложений");
        }
        for (name, att) in e.attachments_named() {
            if f.attachment_by_name(name).is_none_or(|o| o.data.get() != att.data.get()) {
                return fail("вложение");
            }
        }
        let history = |x: &keepass::db::Entry| {
            x.history.as_ref().map_or(vec![], |h| h.get_entries().iter().map(|i| i.fields.clone()).collect())
        };
        if history(&e) != history(&f) {
            return fail("история");
        }
    }
    Ok(())
}
