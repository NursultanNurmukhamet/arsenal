//! Генерация паролей и токенов на системном генераторе случайных чисел.

use rand::{
    Rng, RngExt,
    seq::{IndexedRandom, SliceRandom},
};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.?/";
const AMBIGUOUS: &str = "0O1lI|";

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct PasswordOptions {
    pub length: usize,
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self { length: 24, lower: true, upper: true, digits: true, symbols: true, exclude_ambiguous: false }
    }
}

/// Пароль содержит хотя бы один символ каждого выбранного набора.
pub fn password(o: &PasswordOptions) -> Result<Zeroizing<String>> {
    let sets: Vec<Vec<char>> = [(o.lower, LOWER), (o.upper, UPPER), (o.digits, DIGITS), (o.symbols, SYMBOLS)]
        .into_iter()
        .filter(|(on, _)| *on)
        .map(|(_, s)| s.chars().filter(|c| !(o.exclude_ambiguous && AMBIGUOUS.contains(*c))).collect())
        .collect();
    if sets.is_empty() {
        return Err(Error::Invalid("не выбран ни один набор символов".into()));
    }
    if o.length < sets.len().max(8) || o.length > 1024 {
        return Err(Error::Invalid("длина пароля должна быть от 8 до 1024".into()));
    }
    let mut rng = rand::rng();
    let all: Vec<char> = sets.iter().flatten().copied().collect();
    let mut out: Zeroizing<Vec<char>> = Zeroizing::new(Vec::with_capacity(o.length));
    for s in &sets {
        out.push(*s.choose(&mut rng).expect("набор не пуст"));
    }
    while out.len() < o.length {
        out.push(*all.choose(&mut rng).expect("набор не пуст"));
    }
    out.shuffle(&mut rng);
    Ok(Zeroizing::new(out.iter().collect()))
}

/// Токен из `bytes` случайных байт в base64url.
pub fn token(bytes: usize) -> Result<Zeroizing<String>> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    if !(16..=256).contains(&bytes) {
        return Err(Error::Invalid("размер токена должен быть от 16 до 256 байт".into()));
    }
    let mut buf = Zeroizing::new(vec![0u8; bytes]);
    rand::rng().fill_bytes(&mut buf);
    Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(&*buf)))
}

/// Фраза из произносимых псевдослов. Вместе с ней возвращается энтропия в битах.
pub fn passphrase(words: usize, separator: &str) -> Result<(Zeroizing<String>, f64)> {
    const C: &[u8] = b"bdfgklmnprstvz";
    const V: &[u8] = b"aeiou";
    const SYLLABLES: usize = 3;
    if !(4..=20).contains(&words) {
        return Err(Error::Invalid("число слов должно быть от 4 до 20".into()));
    }
    let mut rng = rand::rng();
    let mut out = Zeroizing::new(String::new());
    for i in 0..words {
        if i > 0 {
            out.push_str(separator);
        }
        for _ in 0..SYLLABLES {
            out.push(C[rng.random_range(0..C.len())] as char);
            out.push(V[rng.random_range(0..V.len())] as char);
        }
    }
    let bits = (words * SYLLABLES) as f64 * ((C.len() * V.len()) as f64).log2();
    Ok((out, bits))
}
