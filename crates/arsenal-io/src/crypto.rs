//! Тонкие обёртки над готовыми криптографическими крейтами. Своих алгоритмов здесь нет.

use aes::Aes256;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::STANDARD};
use cbc::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{Error, Result, format};

pub type Key = Zeroizing<[u8; 32]>;

pub fn b64(data: &[u8]) -> String {
    STANDARD.encode(data)
}

pub fn unb64(s: &str) -> Result<Vec<u8>> {
    STANDARD.decode(s.trim()).map_err(|_| format("неверный Base64"))
}

/// Argon2id. Память ограничена 1 ГиБ, общий объём работы тоже: параметры приходят из файла.
pub fn argon2id(password: &[u8], salt: &[u8], memory_kib: u32, iterations: u32, lanes: u32) -> Result<Key> {
    let work = u64::from(memory_kib) * u64::from(iterations);
    if memory_kib > 1024 * 1024 || work > 64 * 1024 * 1024 || iterations == 0 || !(1..=64).contains(&lanes) {
        return Err(Error::Unsupported("параметры Argon2 вне допустимых пределов".into()));
    }
    let bad = |_| format("неверные параметры Argon2");
    let params = Params::new(memory_kib, iterations, lanes, Some(32)).map_err(bad)?;
    let mut out = Key::default();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(password, salt, &mut *out).map_err(bad)?;
    Ok(out)
}

pub struct BitwardenKdf<'a> {
    pub kind: u64,
    pub iterations: u64,
    pub memory_mib: Option<u64>,
    pub parallelism: Option<u64>,
    /// Строка Base64 используется как есть, без декодирования.
    pub salt: &'a str,
}

/// Ключи шифрования и проверки подлинности экспорта Bitwarden, защищённого паролем.
pub struct BitwardenKeys {
    enc: Key,
    mac: Key,
}

pub fn bitwarden_keys(password: &str, kdf: &BitwardenKdf) -> Result<BitwardenKeys> {
    let limits = || Error::Unsupported("параметры шифрования Bitwarden вне допустимых пределов".into());
    let small = |v: u64| u32::try_from(v).map_err(|_| limits());
    let master = match kdf.kind {
        0 => {
            if !(1..=5_000_000).contains(&kdf.iterations) {
                return Err(limits());
            }
            let mut out = Key::default();
            pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), kdf.salt.as_bytes(), small(kdf.iterations)?, &mut *out);
            out
        }
        1 => {
            let memory = kdf.memory_mib.ok_or_else(limits)?.checked_mul(1024).ok_or_else(limits)?;
            let salt = Sha256::digest(kdf.salt.as_bytes());
            let lanes = small(kdf.parallelism.ok_or_else(limits)?)?;
            argon2id(password.as_bytes(), &salt, small(memory)?, small(kdf.iterations)?, lanes)?
        }
        _ => {
            return Err(Error::Unsupported("неизвестный способ получения ключа Bitwarden".into()));
        }
    };
    let hk = Hkdf::<Sha256>::from_prk(&*master).map_err(|_| limits())?;
    let mut keys = BitwardenKeys { enc: Key::default(), mac: Key::default() };
    hk.expand(b"enc", &mut *keys.enc).map_err(|_| limits())?;
    hk.expand(b"mac", &mut *keys.mac).map_err(|_| limits())?;
    Ok(keys)
}

/// Расшифровывает строку вида `2.iv|данные|mac`. HMAC проверяется до расшифровки за постоянное время.
pub fn bitwarden_decrypt(s: &str, keys: &BitwardenKeys) -> Result<Zeroizing<Vec<u8>>> {
    let body = s.strip_prefix("2.").ok_or_else(|| Error::Unsupported("неизвестный тип шифрования Bitwarden".into()))?;
    let parts: Vec<&str> = body.split('|').collect();
    let [iv, data, tag] = parts.as_slice() else {
        return Err(format("зашифрованные данные Bitwarden"));
    };
    let (iv, data, tag) = (unb64(iv)?, unb64(data)?, unb64(tag)?);
    let mut mac = Hmac::<Sha256>::new_from_slice(&*keys.mac).map_err(|_| Error::WrongPassword)?;
    mac.update(&iv);
    mac.update(&data);
    mac.verify_slice(&tag).map_err(|_| Error::WrongPassword)?;
    cbc::Decryptor::<Aes256>::new_from_slices(&*keys.enc, &iv)
        .map_err(|_| format("зашифрованные данные Bitwarden"))?
        .decrypt_padded_vec::<Pkcs7>(&data)
        .map(Zeroizing::new)
        .map_err(|_| Error::WrongPassword)
}
