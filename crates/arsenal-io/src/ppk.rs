//! Запись ключа PuTTY версии 3.
//! Формат: https://the.earth.li/~sgtatham/putty/latest/htmldoc/AppendixC.html

use aes::Aes256;
use argon2::{Algorithm, Argon2, Params, Version};
use cbc::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::NoPadding};
use hmac::{Hmac, KeyInit, Mac};
use rand::Rng;
use sha2::Sha256;
use ssh_key::{Mpint, PrivateKey, encoding::Encode, private::KeypairData};
use zeroize::Zeroizing;

use crate::{
    crypto::b64,
    error::{Error, Result},
};

const MEMORY_KIB: u32 = 64 * 1024;
const PASSES: u32 = 3;
const BLOCK: usize = 16;

/// Файл .ppk; с парольной фразой ключ шифруется Argon2id и AES-256-CBC.
pub fn write(key: &PrivateKey, passphrase: Option<&str>) -> Result<Zeroizing<Vec<u8>>> {
    let fail = || Error::Invalid("не удалось записать .ppk".into());
    let public = key.public_key().to_bytes().map_err(|_| fail())?;
    let mut private = private_blob(key.key_data())?;
    let algorithm = key.algorithm().to_string();
    // Комментарий занимает одну строку заголовка.
    let comment: String = key.comment().to_string().chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let passphrase = passphrase.filter(|p| !p.is_empty());
    let encryption = if passphrase.is_some() { "aes256-cbc" } else { "none" };

    let mut rng = rand::rng();
    let mut salt = [0u8; 16];
    let mut derived = Zeroizing::new([0u8; 80]);
    if let Some(p) = passphrase {
        rng.fill_bytes(&mut salt);
        let params = Params::new(MEMORY_KIB, PASSES, 1, Some(derived.len())).map_err(|_| fail())?;
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(p.as_bytes(), &salt, &mut *derived)
            .map_err(|_| fail())?;
        let mut padding = [0u8; BLOCK];
        rng.fill_bytes(&mut padding);
        let extra = private.len().next_multiple_of(BLOCK) - private.len();
        private.extend_from_slice(&padding[..extra]);
    }
    let (aes_key, rest) = derived.split_at(32);
    let (iv, mac_key) = rest.split_at(BLOCK);

    // MAC считается по открытому тексту вместе с дополнением; у незашифрованного файла ключ MAC пустой.
    let mut mac = Hmac::<Sha256>::new_from_slice(if passphrase.is_some() { mac_key } else { &[] }).map_err(|_| fail())?;
    for part in [algorithm.as_bytes(), encryption.as_bytes(), comment.as_bytes(), &public, &private] {
        mac.update(&u32::try_from(part.len()).map_err(|_| fail())?.to_be_bytes());
        mac.update(part);
    }
    let tag = mac.finalize().into_bytes();
    if passphrase.is_some() {
        let cipher = cbc::Encryptor::<Aes256>::new_from_slices(aes_key, iv).map_err(|_| fail())?;
        private = Zeroizing::new(cipher.encrypt_padded_vec::<NoPadding>(&private));
    }

    let mut out = Zeroizing::new(format!("PuTTY-User-Key-File-3: {algorithm}\nEncryption: {encryption}\nComment: {comment}\n"));
    lines(&mut out, "Public-Lines", &public);
    if passphrase.is_some() {
        out.push_str(&format!(
            "Key-Derivation: Argon2id\nArgon2-Memory: {MEMORY_KIB}\nArgon2-Passes: {PASSES}\nArgon2-Parallelism: 1\nArgon2-Salt: {}\n",
            hex(&salt)
        ));
    }
    lines(&mut out, "Private-Lines", &private);
    out.push_str(&format!("Private-MAC: {}\n", hex(&tag)));
    Ok(Zeroizing::new(out.as_bytes().to_vec()))
}

/// Закрытая часть в раскладке PuTTY.
fn private_blob(data: &KeypairData) -> Result<Zeroizing<Vec<u8>>> {
    let fail = |_| Error::Invalid("не удалось записать .ppk".into());
    // Буфер с запасом, чтобы при росте не оставались незатёртые копии.
    let mut out = Zeroizing::new(Vec::with_capacity(16 * 1024));
    match data {
        KeypairData::Ed25519(k) => k.private.as_ref().as_slice().encode(&mut *out).map_err(fail)?,
        KeypairData::Rsa(k) => {
            let k = k.private();
            for n in [k.d(), k.p(), k.q(), k.iqmp()] {
                n.encode(&mut *out).map_err(fail)?;
            }
        }
        KeypairData::Ecdsa(k) => Mpint::from_bytes(k.private_key_bytes()).and_then(|n| n.encode(&mut *out)).map_err(fail)?,
        _ => return Err(Error::Unsupported("тип ключа для .ppk".into())),
    }
    Ok(out)
}

fn lines(out: &mut String, name: &str, data: &[u8]) {
    let text = Zeroizing::new(b64(data));
    out.push_str(&format!("{name}: {}\n", text.len().div_ceil(64)));
    let mut rest = text.as_str();
    while !rest.is_empty() {
        let (line, tail) = rest.split_at(rest.len().min(64));
        out.push_str(line);
        out.push('\n');
        rest = tail;
    }
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}
