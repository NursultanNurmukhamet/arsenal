//! Шифрование служебных файлов готовым AEAD (XChaCha20-Poly1305).
//!
//! Случайный ключ лежит внутри самого хранилища KDBX, в общих данных базы. Поэтому он защищён
//! мастер-паролем, а при смене пароля атомарно перешифровывается вместе с базой.

use arsenal_core::{
    keepass::{
        Database,
        db::{CustomDataItem, CustomDataValue, Times},
    },
    vault::write_file_atomic,
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use rand::Rng;
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{ApiError, Result};

const ID: &str = "Arsenal.VaultId";
const KEY: &str = "Arsenal.StateKey";

pub struct VaultKeys {
    pub id: Uuid,
    root: Zeroizing<[u8; 32]>,
}

impl VaultKeys {
    pub fn read(db: &Database) -> Option<Self> {
        let get = |name: &str| db.meta.custom_data.get(name)?.value.as_ref();
        let Some(CustomDataValue::String(id)) = get(ID) else { return None };
        // Библиотека возвращает любую строку base64 уже раскодированной.
        let bytes = Zeroizing::new(match get(KEY)? {
            CustomDataValue::Binary(b) => b.clone(),
            CustomDataValue::String(s) => B64.decode(s.as_bytes()).ok()?,
        });
        Some(Self { id: id.parse().ok()?, root: Zeroizing::new(bytes.as_slice().try_into().ok()?) })
    }

    /// Создаёт идентификатор и ключ. Базу после этого нужно сохранить.
    pub fn create(db: &mut Database) -> Self {
        let mut root = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(root.as_mut());
        let id = Uuid::new_v4();
        let mut put = |name: &str, value: CustomDataValue| {
            db.meta
                .custom_data
                .insert(name.into(), CustomDataItem { value: Some(value), last_modification_time: Some(Times::now()) });
        };
        put(ID, CustomDataValue::String(id.to_string()));
        put(KEY, CustomDataValue::Binary(root.to_vec()));
        Self { id, root }
    }

    pub fn sealer(&self, purpose: &str) -> Sealer {
        let mut key = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(None, self.root.as_ref())
            .expand(purpose.as_bytes(), key.as_mut())
            .expect("32 байта допустимы для HKDF-SHA256");
        Sealer(XChaCha20Poly1305::new_from_slice(key.as_ref()).expect("ключ 32 байта"))
    }
}

pub struct Sealer(XChaCha20Poly1305);

impl Sealer {
    /// Результат: nonce (24 байта) + шифртекст.
    pub fn seal(&self, aad: &[u8], data: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; 24];
        rand::rng().fill_bytes(&mut nonce);
        let ct =
            self.0.encrypt(&XNonce::from(nonce), Payload { msg: data, aad }).expect("шифрование в память не завершается ошибкой");
        [nonce.as_slice(), &ct].concat()
    }

    pub fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let broken = || ApiError::new("internal", "служебный файл повреждён или подменён");
        let (nonce, ct) = sealed.split_at_checked(24).ok_or_else(broken)?;
        let nonce: [u8; 24] = nonce.try_into().map_err(|_| broken())?;
        self.0.decrypt(&XNonce::from(nonce), Payload { msg: ct, aad }).map(Zeroizing::new).map_err(|_| broken())
    }

    pub fn write_json<T: serde::Serialize>(&self, path: &std::path::Path, aad: &[u8], value: &T) -> Result<()> {
        let plain = Zeroizing::new(serde_json::to_vec(value)?);
        Ok(write_file_atomic(path, &self.seal(aad, &plain))?)
    }

    pub fn read_json<T: serde::de::DeserializeOwned>(&self, path: &std::path::Path, aad: &[u8]) -> Result<T> {
        Ok(serde_json::from_slice(&self.open(aad, &std::fs::read(path)?)?)?)
    }
}
