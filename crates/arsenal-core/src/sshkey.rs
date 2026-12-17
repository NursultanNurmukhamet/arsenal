//! SSH-ключи: генерация, импорт, проверка.

use serde::{Deserialize, Serialize};
use ssh_key::{
    Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey,
    private::{KeypairData, RsaKeypair},
};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

fn err(e: ssh_key::Error) -> Error {
    Error::Ssh(e.to_string())
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KeyAlgorithm {
    Ed25519,
    Rsa4096,
}

#[derive(Debug, Clone, Serialize)]
pub struct KeyInfo {
    pub algorithm: String,
    pub bits: Option<usize>,
    pub fingerprint: String,
    pub public_key: String,
    pub comment: String,
    pub encrypted: bool,
    /// Причина, если ключ слабый.
    pub weakness: Option<String>,
}

pub fn generate(alg: KeyAlgorithm, comment: &str) -> Result<PrivateKey> {
    let mut rng = rand::rng();
    let mut key = match alg {
        KeyAlgorithm::Ed25519 => PrivateKey::random(&mut rng, Algorithm::Ed25519).map_err(err)?,
        KeyAlgorithm::Rsa4096 => {
            let pair = RsaKeypair::random(&mut rng, 4096).map_err(err)?;
            PrivateKey::new(KeypairData::from(pair), "").map_err(err)?
        }
    };
    key.set_comment(comment);
    Ok(key)
}

/// Разбирает OpenSSH и PuTTY (.ppk). Зашифрованный ключ расшифровывается, если дана фраза.
pub fn parse(text: &str, passphrase: Option<&str>) -> Result<PrivateKey> {
    let text = text.trim();
    if text.starts_with("PuTTY-User-Key-File-") {
        return PrivateKey::from_ppk(text, passphrase.map(str::to_owned)).map_err(err);
    }
    let key = PrivateKey::from_openssh(text).map_err(|e| {
        if text.contains("BEGIN RSA PRIVATE KEY") || text.contains("BEGIN EC PRIVATE KEY") {
            Error::Ssh("старый формат PEM; преобразуйте ключ командой ssh-keygen -p -f <файл>".into())
        } else {
            err(e)
        }
    })?;
    match passphrase {
        Some(p) if key.is_encrypted() => key.decrypt(p).map_err(|_| Error::Ssh("неверная парольная фраза ключа".into())),
        _ => Ok(key),
    }
}

pub fn to_openssh(key: &PrivateKey, passphrase: Option<&str>) -> Result<Zeroizing<String>> {
    match passphrase.filter(|p| !p.is_empty()) {
        Some(p) => key.encrypt(&mut rand::rng(), p).and_then(|k| k.to_openssh(LineEnding::LF)).map_err(err),
        None => key.to_openssh(LineEnding::LF).map_err(err),
    }
}

pub fn info(key: &PrivateKey) -> Result<KeyInfo> {
    let mut i = public_info(key.public_key())?;
    i.encrypted = key.is_encrypted();
    Ok(i)
}

pub fn public_info(key: &PublicKey) -> Result<KeyInfo> {
    let bits = key.key_data().rsa().map(|r| r.key_size() as usize);
    let weakness = match (key.algorithm(), bits) {
        (Algorithm::Dsa, _) => Some("DSA устарел и отключён в OpenSSH".to_owned()),
        (_, Some(b)) if b < 3072 => Some(format!("RSA {b} бит, рекомендуется не меньше 3072")),
        _ => None,
    };
    Ok(KeyInfo {
        algorithm: key.algorithm().to_string(),
        bits,
        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        public_key: key.to_openssh().map_err(err)?,
        comment: key.comment().to_string(),
        encrypted: false,
        weakness,
    })
}

/// Публичный ключ соответствует приватному (комментарий не учитывается).
pub fn matches(private: &PrivateKey, public: &str) -> Result<bool> {
    let public = PublicKey::from_openssh(public.trim()).map_err(err)?;
    Ok(public.key_data() == private.public_key().key_data())
}
