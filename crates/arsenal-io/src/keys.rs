//! Приватные ключи из чужих файлов приводятся к формату OpenSSH, который хранит Arsenal.

use aes::{Aes128, Aes192, Aes256};
use arsenal_core::{
    model::S_PRIVATE_KEY,
    sshkey::{self, KeyInfo},
};
use cbc::cipher::{BlockCipherDecrypt, BlockModeDecrypt, KeyInit, KeyIvInit, block_padding::Pkcs7};
use md5::{Digest, Md5};
use p256::elliptic_curve::sec1::ToSec1Point;
use pkcs8::{DecodePrivateKey, EncryptedPrivateKeyInfoRef, pkcs5};
use rsa::pkcs1::DecodeRsaPrivateKey;
use ssh_key::{
    Kdf, PrivateKey,
    private::{EcdsaKeypair, Ed25519Keypair, KeypairData, RsaKeypair},
    public::{Ed25519PublicKey, KeyData},
};
use zeroize::Zeroizing;

use crate::{
    ImportItem,
    common::PASSWORD,
    crypto::unb64,
    error::{Error, Result, format},
};

pub const MAX_KEY: usize = 64 * 1024;
/// bcrypt с большим числом раундов выполнялся бы часами.
const MAX_ROUNDS: u32 = 1000;
const MAX_PBKDF2: u32 = 10_000_000;
const MAX_SCRYPT_MEMORY: u64 = 256 * 1024 * 1024;
/// DER ключа RSA на 16384 бита занимает около 9,5 КБ; большие числа только тратили бы процессор.
const MAX_DER: usize = 10 * 1024;
const MAX_RSA_BITS: u32 = 16384;

pub struct ImportedKey {
    /// Текст ключа: OpenSSH или исходный, если разобрать не удалось.
    text: Zeroizing<String>,
    info: Option<KeyInfo>,
    /// Исходный ключ был защищён парольной фразой.
    pub encrypted: bool,
    /// Подошедшая парольная фраза.
    passphrase: Option<Zeroizing<String>>,
    pub error: Option<String>,
}

const PPK: &str = "PuTTY-User-Key-File-";
const OPENSSH: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";

pub fn looks_like_key(b: &[u8]) -> bool {
    let b = b.trim_ascii_start();
    let b = b.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(b);
    if b.len() > MAX_KEY {
        return false;
    }
    if b.starts_with(PPK.as_bytes()) {
        return true;
    }
    let line = b.split(|c| *c == b'\n').next().unwrap_or_default().trim_ascii_end();
    // openssl ecparam пишет перед ключом EC блок с параметрами кривой.
    let params = line == b"-----BEGIN EC PARAMETERS-----" && b.windows(26).any(|w| w == b"-----BEGIN EC PRIVATE KEY-");
    params || line.starts_with(b"-----BEGIN ") && line.ends_with(b"PRIVATE KEY-----")
}

/// Текст от начала самого ключа: перед PEM бывают параметры кривой или пояснения openssl.
fn trimmed(text: &str) -> &str {
    let text = text.trim_start_matches('\u{feff}').trim();
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        let l = line.trim();
        if l.starts_with("-----BEGIN ") && l.ends_with("PRIVATE KEY-----") {
            return &text[at..];
        }
        at += line.len();
    }
    text
}

pub fn is_encrypted(text: &str) -> bool {
    let t = trimmed(text);
    if t.starts_with(PPK) {
        return t.lines().any(|l| l.starts_with("Encryption: ") && l != "Encryption: none");
    }
    if t.starts_with(OPENSSH) {
        return PrivateKey::from_openssh(t).is_ok_and(|k| k.is_encrypted());
    }
    t.starts_with("-----BEGIN ENCRYPTED") || t.contains("Proc-Type: 4,ENCRYPTED")
}

/// Разбирает приватный ключ OpenSSH, PuTTY (.ppk) или PEM (PKCS#1, PKCS#8, SEC1) и снимает с него шифрование.
///
/// Текст может быть враждебным: размер и параметры KDF ограничены, паника сторонних крейтов перехватывается,
/// соответствие открытой части закрытой проверяется. Лишняя парольная фраза у открытого ключа не мешает.
pub fn parse_key(text: &str, passphrase: Option<&str>) -> Result<PrivateKey> {
    let text = trimmed(text);
    if text.len() > MAX_KEY {
        return Err(Error::TooLarge("ключ".into()));
    }
    let passphrase = passphrase.filter(|p| !p.is_empty());
    std::panic::catch_unwind(|| open(text, passphrase)).unwrap_or_else(|_| Err(format("ключ")))
}

fn open(text: &str, passphrase: Option<&str>) -> Result<PrivateKey> {
    let need = || passphrase.ok_or(Error::PasswordRequired);
    let key = if text.starts_with(PPK) {
        let encrypted = is_encrypted(text);
        check_ppk(text)?;
        if encrypted {
            need()?;
        }
        PrivateKey::from_ppk(text, passphrase.map(str::to_owned)).map_err(|e| match e {
            // Тип вложенной ошибки крейт не открывает; несовпадение MAC у него единственный признак неверной фразы.
            ssh_key::Error::Ppk(e) if encrypted && e.to_string() == "incorrect MAC" => Error::WrongPassword,
            _ => format("файл .ppk"),
        })?
    } else if text.starts_with(OPENSSH) {
        let key = PrivateKey::from_openssh(text).map_err(|_| format("ключ OpenSSH"))?;
        if key.is_encrypted() {
            if matches!(key.kdf(), Kdf::Bcrypt { rounds, .. } if *rounds > MAX_ROUNDS) {
                return Err(Error::Unsupported("слишком много раундов шифрования ключа".into()));
            }
            key.decrypt(need()?).map_err(|_| Error::WrongPassword)?
        } else {
            key
        }
    } else {
        pem(text, passphrase)?
    };
    consistent(&key)?;
    Ok(key)
}

/// Открытая часть вычисляется из закрытой заново: подменённый файл не должен показать чужой отпечаток.
fn consistent(key: &PrivateKey) -> Result<()> {
    let data = key.key_data();
    let ok = KeyData::try_from(data).is_ok_and(|d| d == *key.public_key().key_data())
        && match data {
            KeypairData::Ed25519(k) => Ed25519PublicKey::from(&k.private) == k.public,
            KeypairData::Rsa(k) => k.key_size() <= MAX_RSA_BITS && rsa::PrivateKey::try_from(k).is_ok(),
            KeypairData::Ecdsa(k) => {
                let secret = k.private_key_bytes();
                let same = match k {
                    EcdsaKeypair::NistP256 { .. } => p256::SecretKey::from_slice(secret).map(ec256),
                    EcdsaKeypair::NistP384 { .. } => p384::SecretKey::from_slice(secret).map(ec384),
                    EcdsaKeypair::NistP521 { .. } => p521::SecretKey::from_slice(secret).map(ec521),
                };
                same.is_ok_and(|s| s.public_key_bytes() == k.public_key_bytes())
            }
            _ => true,
        };
    if ok {
        Ok(())
    } else {
        Err(format("открытая часть ключа не соответствует закрытой"))
    }
}

fn ec256(k: p256::SecretKey) -> EcdsaKeypair {
    EcdsaKeypair::NistP256 { public: k.public_key().to_sec1_point(false), private: k.into() }
}

fn ec384(k: p384::SecretKey) -> EcdsaKeypair {
    EcdsaKeypair::NistP384 { public: k.public_key().to_sec1_point(false), private: k.into() }
}

fn ec521(k: p521::SecretKey) -> EcdsaKeypair {
    EcdsaKeypair::NistP521 { public: k.public_key().to_sec1_point(false), private: k.into() }
}

/// PEM в стиле OpenSSL: так выглядят ключи AWS и ssh-keygen до версии 7.8.
fn pem(text: &str, passphrase: Option<&str>) -> Result<PrivateKey> {
    let bad = || format("ключ PEM");
    let mut lines = text.lines().map(str::trim);
    let label = lines
        .next()
        .and_then(|l| l.strip_prefix("-----BEGIN ")?.strip_suffix("-----"))
        .ok_or_else(|| format("это не приватный ключ"))?;
    let end = format!("-----END {label}-----");
    let (mut legacy, mut dek, mut closed) = (false, None, false);
    let mut body = Zeroizing::new(String::with_capacity(text.len()));
    for l in lines {
        if l == end {
            closed = true;
            break;
        }
        match l.split_once(':') {
            Some(("Proc-Type", v)) => legacy = v.trim() == "4,ENCRYPTED",
            Some(("DEK-Info", v)) => dek = Some(v.trim()),
            Some(_) => {}
            None => body.push_str(l),
        }
    }
    if !closed {
        return Err(bad());
    }
    let data = Zeroizing::new(unb64(&body)?);
    if data.len() > MAX_DER {
        return Err(Error::TooLarge("ключ".into()));
    }
    if legacy {
        let phrase = passphrase.ok_or(Error::PasswordRequired)?;
        let plain = legacy_decrypt(dek.ok_or_else(bad)?, &data, phrase)?;
        // Проверки целостности в этом формате нет: неверная фраза даёт мусор вместо DER.
        return der(label, &plain).map_err(|_| Error::WrongPassword);
    }
    if label == "ENCRYPTED PRIVATE KEY" {
        let info = EncryptedPrivateKeyInfoRef::try_from(data.as_slice())
            .map_err(|_| Error::Unsupported("способ шифрования ключа PKCS#8".into()))?;
        let pkcs5::EncryptionScheme::Pbes2(params) = &info.encryption_algorithm else {
            return Err(Error::Unsupported("устаревшее шифрование PKCS#8 (PBES1)".into()));
        };
        let cheap = match &params.kdf {
            pkcs5::pbes2::Kdf::Pbkdf2(k) => k.iteration_count <= MAX_PBKDF2,
            pkcs5::pbes2::Kdf::Scrypt(k) => {
                let memory = k.cost_parameter.saturating_mul(u64::from(k.block_size) * 128);
                memory <= MAX_SCRYPT_MEMORY && k.parallelization <= 16
            }
            _ => false,
        };
        if !cheap {
            return Err(Error::Unsupported("слишком тяжёлые параметры шифрования ключа".into()));
        }
        let phrase = passphrase.ok_or(Error::PasswordRequired)?;
        let plain = info.decrypt(phrase).map_err(|_| Error::WrongPassword)?;
        return der("PRIVATE KEY", plain.as_bytes());
    }
    der(label, &data)
}

fn der(label: &str, data: &[u8]) -> Result<PrivateKey> {
    let rsa = |k: rsa::PrivateKey| RsaKeypair::try_from(k).ok().map(KeypairData::from);
    let pair = match label {
        "RSA PRIVATE KEY" => rsa::PrivateKey::from_pkcs1_der(data).ok().and_then(rsa),
        "EC PRIVATE KEY" => (p256::SecretKey::from_sec1_der(data).map(ec256))
            .or_else(|_| p384::SecretKey::from_sec1_der(data).map(ec384))
            .or_else(|_| p521::SecretKey::from_sec1_der(data).map(ec521))
            .ok()
            .or_else(|| explicit_ec(data))
            .map(KeypairData::from),
        "PRIVATE KEY" => (rsa::PrivateKey::from_pkcs8_der(data).ok().and_then(rsa))
            .or_else(|| {
                let k = ed25519_dalek::SigningKey::from_pkcs8_der(data).ok()?;
                Some(Ed25519Keypair::from(k).into())
            })
            .or_else(|| Some(ec256(p256::SecretKey::from_pkcs8_der(data).ok()?).into()))
            .or_else(|| Some(ec384(p384::SecretKey::from_pkcs8_der(data).ok()?).into()))
            .or_else(|| Some(ec521(p521::SecretKey::from_pkcs8_der(data).ok()?).into()))
            .or_else(|| Some(explicit_ec(ec_in_pkcs8(data)?)?.into())),
        _ => return Err(Error::Unsupported("тип ключа PEM".into())),
    };
    let pair = pair.ok_or_else(|| format("ключ PEM повреждён или его тип не поддерживается"))?;
    PrivateKey::new(pair, "").map_err(|_| format("ключ PEM"))
}

/// Один элемент DER: тег, содержимое и остаток. Длины больше 64 КБ не нужны: размер ключа уже ограничен.
fn tlv(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (len, d, tag) = match d {
        [tag, n @ 0..=0x7F, rest @ ..] => (usize::from(*n), rest, *tag),
        [tag, 0x81, n, rest @ ..] => (usize::from(*n), rest, *tag),
        [tag, 0x82, a, b, rest @ ..] => (usize::from(u16::from_be_bytes([*a, *b])), rest, *tag),
        _ => return None,
    };
    let (value, rest) = d.split_at_checked(len)?;
    Some((tag, value, rest))
}

/// Ключ EC внутри PKCS#8.
fn ec_in_pkcs8(data: &[u8]) -> Option<&[u8]> {
    const EC_PUBLIC_KEY: &[u8] = &[0x06, 7, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 2, 1];
    let (0x30, body, []) = tlv(data)? else { return None };
    let (0x02, _, rest) = tlv(body)? else { return None };
    let (0x30, algorithm, rest) = tlv(rest)? else { return None };
    let (0x04, key, _) = tlv(rest)? else { return None };
    algorithm.starts_with(EC_PUBLIC_KEY).then_some(key)
}

/// ssh-keygen в macOS (LibreSSL) вместо имени кривой пишет её полное описание, которое крейты не читают.
/// Описанию не верим: кривая берётся по длине открытой части, и вычисленная на ней открытая часть должна совпасть.
fn explicit_ec(data: &[u8]) -> Option<EcdsaKeypair> {
    let (0x30, body, []) = tlv(data)? else { return None };
    let (0x02, [1], rest) = tlv(body)? else { return None };
    let (0x04, secret, mut rest) = tlv(rest)? else { return None };
    let mut public = None;
    while !rest.is_empty() {
        let (tag, value, next) = tlv(rest)?;
        if tag == 0xA1 {
            let (0x03, [0, point @ ..], []) = tlv(value)? else { return None };
            public = Some(point);
        }
        rest = next;
    }
    let public = public?;
    let size = public.len() / 2;
    let mut padded = Zeroizing::new(vec![0u8; size.checked_sub(secret.len())?]);
    padded.extend_from_slice(secret);
    let pair = match size {
        32 => ec256(p256::SecretKey::from_slice(&padded).ok()?),
        48 => ec384(p384::SecretKey::from_slice(&padded).ok()?),
        66 => ec521(p521::SecretKey::from_slice(&padded).ok()?),
        _ => return None,
    };
    (pair.public_key_bytes() == public).then_some(pair)
}

/// Старое шифрование PEM из OpenSSL (`Proc-Type: 4,ENCRYPTED`). Только чтение: формат слабый.
fn legacy_decrypt(dek: &str, data: &[u8], phrase: &str) -> Result<Zeroizing<Vec<u8>>> {
    let (name, iv) = dek.split_once(',').ok_or_else(|| format("ключ PEM"))?;
    let iv = unhex(iv.trim()).filter(|v| v.len() >= 8).ok_or_else(|| format("ключ PEM"))?;
    // EVP_BytesToKey: MD5, один проход, соль — первые 8 байт IV.
    let mut key = Zeroizing::new(Vec::with_capacity(48));
    while key.len() < 32 {
        let mut h = Md5::new();
        h.update(&key[key.len().saturating_sub(16)..]);
        h.update(phrase.as_bytes());
        h.update(&iv[..8]);
        key.extend_from_slice(&h.finalize());
    }
    match name.trim() {
        "AES-128-CBC" => cbc_open::<Aes128>(&key[..16], &iv, data),
        "AES-192-CBC" => cbc_open::<Aes192>(&key[..24], &iv, data),
        "AES-256-CBC" => cbc_open::<Aes256>(&key[..32], &iv, data),
        "DES-EDE3-CBC" => cbc_open::<des::TdesEde3>(&key[..24], &iv, data),
        _ => Err(Error::Unsupported("шифр ключа PEM".into())),
    }
}

fn cbc_open<C: BlockCipherDecrypt + KeyInit>(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    cbc::Decryptor::<C>::new_from_slices(key, iv)
        .map_err(|_| format("ключ PEM"))?
        .decrypt_padded_vec::<Pkcs7>(data)
        .map(Zeroizing::new)
        .map_err(|_| Error::WrongPassword)
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|n| u8::from_str_radix(&s[n..n + 2], 16).ok()).collect()
}

/// Никогда не падает: неразобранный ключ остаётся исходным текстом с ошибкой.
pub fn import(text: &str, passphrase: Option<&str>) -> ImportedKey {
    let text = trimmed(text);
    let passphrase = passphrase.filter(|p| !p.is_empty());
    let mut out =
        ImportedKey { text: Zeroizing::new(format!("{text}\n")), info: None, encrypted: false, passphrase: None, error: None };
    let key = match parse_key(text, passphrase) {
        Ok(key) => key,
        Err(e) => {
            out.error = Some(match e {
                Error::PasswordRequired => "ключ зашифрован, нужна парольная фраза".into(),
                Error::WrongPassword => "неверная парольная фраза ключа".into(),
                e => e.to_string(),
            });
            if text.len() <= MAX_KEY {
                out.encrypted = is_encrypted(text);
                // Открытая часть ключа OpenSSH видна и без фразы.
                out.info = Some(text)
                    .filter(|t| out.encrypted && t.starts_with(OPENSSH))
                    .and_then(|t| sshkey::info(&PrivateKey::from_openssh(t).ok()?).ok());
            }
            return out;
        }
    };
    out.encrypted = is_encrypted(text);
    let used = passphrase.filter(|_| out.encrypted);
    out.passphrase = used.map(|p| Zeroizing::new(p.to_owned()));
    let stored = if text.starts_with(OPENSSH) { Ok(out.text.clone()) } else { sshkey::to_openssh(&key, used) };
    match stored.and_then(|t| Ok((t, sshkey::info(&key)?))) {
        Ok((text, info)) => {
            out.text = text;
            out.info = Some(info);
        }
        Err(e) => out.error = Some(e.to_string()),
    }
    out
}

/// Параметры Argon2 в .ppk задаёт автор файла.
fn check_ppk(text: &str) -> Result<()> {
    // Повторённую строку крейт читает последней, поэтому берём наибольшее значение.
    let get = |name: &str| text.lines().filter_map(|l| l.strip_prefix(name)?.trim().parse::<u64>().ok()).max().unwrap_or(0);
    let (memory, passes) = (get("Argon2-Memory:"), get("Argon2-Passes:"));
    if memory > 1024 * 1024 || memory.saturating_mul(passes) > 64 * 1024 * 1024 {
        return Err(Error::Unsupported("слишком большие параметры Argon2 в файле .ppk".into()));
    }
    Ok(())
}

impl ImportedKey {
    pub fn fill(&self, i: &mut ImportItem) {
        i.patch.secrets.insert(S_PRIVATE_KEY.into(), self.text.clone());
        if let Some(info) = &self.info {
            i.attr("algorithm", &info.algorithm);
            i.attr("fingerprint", &info.fingerprint);
            i.attr("public_key", &info.public_key);
        }
        if let Some(p) = &self.passphrase {
            i.patch.secrets.insert(PASSWORD.into(), p.clone());
        }
        if i.error.is_none() {
            i.error = self.error.clone();
        }
    }

    pub fn comment(&self) -> Option<&str> {
        self.info.as_ref().map(|i| i.comment.trim()).filter(|c| !c.is_empty())
    }
}
