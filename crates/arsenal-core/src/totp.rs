//! Одноразовые коды TOTP (RFC 6238) для второго фактора на сайтах и серверах.
//!
//! Секрет хранится в защищённом поле `otp`, как в KeePassXC: ссылка `otpauth://totp/...`
//! или просто base32. Наружу уходит только код, сам секрет остаётся в ядре.

use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use zeroize::Zeroizing;

/// Имя защищённого поля с секретом.
pub const FIELD: &str = "otp";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

/// Разобранные настройки TOTP.
pub struct Totp {
    secret: Zeroizing<Vec<u8>>,
    pub algorithm: Algorithm,
    pub digits: u32,
    pub period: u64,
    pub issuer: Option<String>,
    pub label: Option<String>,
}

/// Код в данный момент.
#[derive(Debug, Serialize)]
pub struct Code {
    pub code: String,
    /// Сколько секунд код ещё действует.
    pub remaining: u64,
    pub period: u64,
    pub digits: u32,
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct TotpError(pub &'static str);

impl Totp {
    /// Принимает ссылку `otpauth://totp/...` или секрет base32 (пробелы и регистр не важны).
    pub fn parse(text: &str) -> Result<Self, TotpError> {
        let text = text.trim();
        if text.is_empty() {
            return Err(TotpError("секрет пуст"));
        }
        if let Some(rest) = strip_prefix_ci(text, "otpauth://") {
            return Self::parse_uri(rest);
        }
        Ok(Self { secret: decode_base32(text)?, algorithm: Algorithm::Sha1, digits: 6, period: 30, issuer: None, label: None })
    }

    fn parse_uri(rest: &str) -> Result<Self, TotpError> {
        let rest = strip_prefix_ci(rest, "totp/").ok_or(TotpError("поддерживаются только коды по времени (totp)"))?;
        let (label, query) = rest.split_once('?').unwrap_or((rest, ""));
        let label = percent_decode(label);
        let (label_issuer, account) = match label.split_once(':') {
            Some((i, a)) => (Some(i.trim().to_string()), a.trim().to_string()),
            None => (None, label.trim().to_string()),
        };
        let mut totp = Self {
            secret: Zeroizing::new(Vec::new()),
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: 30,
            issuer: label_issuer.filter(|s| !s.is_empty()),
            label: Some(account).filter(|s| !s.is_empty()),
        };
        let mut secret = None;
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let value = Zeroizing::new(percent_decode(value));
            match key.to_ascii_lowercase().as_str() {
                "secret" => secret = Some(decode_base32(&value)?),
                "issuer" if !value.trim().is_empty() => totp.issuer = Some(value.trim().to_string()),
                "algorithm" => {
                    totp.algorithm = match value.to_ascii_uppercase().as_str() {
                        "SHA1" => Algorithm::Sha1,
                        "SHA256" => Algorithm::Sha256,
                        "SHA512" => Algorithm::Sha512,
                        _ => return Err(TotpError("неизвестный алгоритм, нужен SHA1, SHA256 или SHA512")),
                    }
                }
                "digits" => {
                    totp.digits =
                        value.parse().ok().filter(|d| (6..=10).contains(d)).ok_or(TotpError("длина кода от 6 до 10 цифр"))?
                }
                "period" => {
                    totp.period =
                        value.parse().ok().filter(|p| (1..=300).contains(p)).ok_or(TotpError("период от 1 до 300 секунд"))?
                }
                _ => {}
            }
        }
        totp.secret = secret.ok_or(TotpError("в ссылке нет секрета"))?;
        Ok(totp)
    }

    /// Код для момента `unix` (секунды с 1970 года).
    pub fn code_at(&self, unix: u64) -> Code {
        let counter = (unix / self.period).to_be_bytes();
        let hash = match self.algorithm {
            Algorithm::Sha1 => mac::<Hmac<sha1::Sha1>>(&self.secret, &counter),
            Algorithm::Sha256 => mac::<Hmac<sha2::Sha256>>(&self.secret, &counter),
            Algorithm::Sha512 => mac::<Hmac<sha2::Sha512>>(&self.secret, &counter),
        };
        let offset = (hash[hash.len() - 1] & 0x0f) as usize;
        let bin = u32::from_be_bytes([hash[offset] & 0x7f, hash[offset + 1], hash[offset + 2], hash[offset + 3]]);
        let code = u64::from(bin) % 10u64.pow(self.digits);
        Code {
            code: format!("{code:0width$}", width = self.digits as usize),
            remaining: self.period - unix % self.period,
            period: self.period,
            digits: self.digits,
        }
    }

    pub fn now(&self) -> Code {
        let unix = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        self.code_at(unix)
    }
}

fn mac<M: Mac + KeyInit>(key: &[u8], data: &[u8]) -> Zeroizing<Vec<u8>> {
    // HMAC принимает ключ любой длины.
    let mut m = <M as KeyInit>::new_from_slice(key).expect("HMAC принимает любой ключ");
    m.update(data);
    Zeroizing::new(m.finalize().into_bytes().to_vec())
}

fn strip_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| &text[prefix.len()..])
}

fn decode_base32(text: &str) -> Result<Zeroizing<Vec<u8>>, TotpError> {
    let mut out = Zeroizing::new(Vec::with_capacity(text.len() * 5 / 8));
    let (mut buffer, mut bits) = (0u32, 0u32);
    for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-' && *c != '=') {
        let v = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u32 - 'A' as u32,
            c @ '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return Err(TotpError("секрет должен быть в base32: буквы A–Z и цифры 2–7")),
        };
        buffer = (buffer << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    if out.len() < 10 {
        return Err(TotpError("секрет слишком короткий: нужно не меньше 16 символов base32"));
    }
    Ok(out)
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                match u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("zz"), 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                        continue;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238, приложение B: ключ "12345678901234567890" и его удлинения для SHA256/512.
    const SHA1: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const SHA256: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
    const SHA512: &str =
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA";

    fn code(uri: &str, t: u64) -> String {
        Totp::parse(uri).unwrap().code_at(t).code
    }

    #[test]
    fn rfc_6238_vectors() {
        for (t, a, b, c) in [
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (2000000000, "69279037", "90698825", "38618901"),
        ] {
            assert_eq!(code(&format!("otpauth://totp/x?secret={SHA1}&digits=8"), t), a);
            assert_eq!(code(&format!("otpauth://totp/x?secret={SHA256}&digits=8&algorithm=SHA256"), t), b);
            assert_eq!(code(&format!("otpauth://totp/x?secret={SHA512}&digits=8&algorithm=sha512"), t), c);
        }
    }

    #[test]
    fn plain_secret_and_labels() {
        let plain = Totp::parse("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap();
        assert_eq!(plain.code_at(59).code, "287082");
        assert_eq!(plain.code_at(59).remaining, 1);
        assert_eq!(plain.code_at(60).remaining, 30);

        let t = Totp::parse(&format!("otpauth://totp/GitHub:me%40example.com?secret={SHA1}&period=60")).unwrap();
        assert_eq!((t.issuer.as_deref(), t.label.as_deref(), t.period), (Some("GitHub"), Some("me@example.com"), 60));
        let t = Totp::parse(&format!("OTPAUTH://TOTP/acc?issuer=Acme%20Corp&secret={SHA1}")).unwrap();
        assert_eq!(t.issuer.as_deref(), Some("Acme Corp"));
    }

    #[test]
    fn bad_input_is_refused() {
        for bad in [
            "",
            "short",
            "not base32 at all 0189",
            "otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=1",
            "otpauth://totp/x?issuer=nothing",
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=3",
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=0",
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=MD5",
            "otpauth://totp/%E2%82?secret=%",
        ] {
            assert!(Totp::parse(bad).is_err(), "{bad}");
        }
    }
}
