//! Проверка заголовка KDBX до расшифровки.
//!
//! Библиотека keepass доверяет длинам полей и параметрам KDF из файла. Файл может быть чужим (импорт)
//! или подменённым (синхронизация), поэтому параметры проверяются раньше, чем под них выделится память.

/// Что не так с заголовком.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    /// Не KDBX или испорченные длины.
    Bad,
    /// Параметры KDF потребуют слишком много памяти или времени.
    Heavy,
    /// Неизвестная версия формата.
    Version,
}

/// Верхние границы параметров KDF.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub memory_mib: u64,
    /// Память (МБ), умноженная на число проходов.
    pub cost: u64,
    pub passes: u64,
    pub lanes: u64,
    pub aes_rounds: u64,
}

/// Чужой файл при импорте.
pub const IMPORT: Limits = Limits { memory_mib: 2048, cost: 64 * 1024, passes: 100_000, lanes: 64, aes_rounds: 300_000_000 };
/// Своё хранилище: границы те же, что при создании и смене параметров в настройках.
pub const VAULT: Limits = Limits { memory_mib: 4096, cost: 4096 * 1000, passes: 1000, lanes: 64, aes_rounds: 300_000_000 };

const MAGIC: [u8; 4] = [0x03, 0xD9, 0xA2, 0x9A];

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

pub fn check(b: &[u8], limits: &Limits) -> Result<(), HeaderError> {
    use HeaderError::{Bad, Heavy};
    if b.get(..4) != Some(&MAGIC) {
        return Err(Bad);
    }
    match u32_at(b, 4).ok_or(Bad)? {
        0xB54B_FB65 => {
            let rounds = u32_at(b, 120).ok_or(Bad)?;
            return if u64::from(rounds) > limits.aes_rounds { Err(Heavy) } else { Ok(()) };
        }
        0xB54B_FB67 => {}
        _ => return Err(HeaderError::Version),
    }
    let major = u32_at(b, 8).ok_or(Bad)? >> 16;
    let size = if major >= 4 { 4 } else { 2 };
    let mut at = 12usize;
    let mut seen = [false; 256];
    loop {
        let id = *b.get(at).ok_or(Bad)?;
        let raw = b.get(at + 1..at + 1 + size).ok_or(Bad)?;
        let len = raw.iter().rev().fold(0usize, |a, x| a << 8 | usize::from(*x));
        let start = at + 1 + size;
        let value = b.get(start..start.checked_add(len).ok_or(Bad)?).ok_or(Bad)?;
        at = start + len;
        // Повтор поля: проверено было бы одно значение, а библиотека взяла бы другое.
        if std::mem::replace(&mut seen[usize::from(id)], true) && id != 0 {
            return Err(Bad);
        }
        match (id, major >= 4) {
            (0, _) => return Ok(()),
            (3, _) | (10, false) if len != 4 => return Err(Bad),
            (6, false) => {
                let rounds = u64::from_le_bytes(value.try_into().map_err(|_| Bad)?);
                if rounds > limits.aes_rounds {
                    return Err(Heavy);
                }
            }
            (11, true) => {
                let d = variant_dictionary(value).ok_or(Bad)?;
                let get = |n: &str| d.iter().find(|(k, _)| *k == n.as_bytes()).map_or(0, |(_, v)| *v);
                let (memory, passes) = (get("M") / 1024 / 1024, get("I"));
                let lanes = get("P");
                if get("R") > limits.aes_rounds
                    || memory > limits.memory_mib
                    || memory.saturating_mul(passes) > limits.cost
                    || lanes > limits.lanes
                {
                    return Err(Heavy);
                }
                // Без нижней границы память в 0 даёт бесполезно долгий перебор итераций.
                if passes > limits.passes {
                    return Err(Heavy);
                }
            }
            (12, true) => {
                variant_dictionary(value).ok_or(Bad)?;
            }
            _ => {}
        }
    }
}

/// Числовые значения словаря. `None`, если длины не соответствуют типам или ключ повторяется:
/// keepass складывает словарь в HashMap и берёт последнее значение, а проверено было бы первое.
fn variant_dictionary(b: &[u8]) -> Option<Vec<(&[u8], u64)>> {
    let mut out = vec![];
    let mut keys: Vec<&[u8]> = vec![];
    let mut at = 2;
    loop {
        let kind = *b.get(at)?;
        if kind == 0 {
            return Some(out);
        }
        let key_len = u32_at(b, at + 1)? as usize;
        let key = b.get(at + 5..(at + 5).checked_add(key_len)?)?;
        at += 5 + key_len;
        let len = u32_at(b, at)? as usize;
        let value = b.get(at + 4..(at + 4).checked_add(len)?)?;
        at += 4 + len;
        let want = match kind {
            0x04 | 0x0C => 4,
            0x05 | 0x0D => 8,
            0x08 => 1,
            _ => len,
        };
        if len != want || keys.contains(&key) {
            return None;
        }
        keys.push(key);
        if matches!(kind, 0x04 | 0x05) {
            out.push((key, value.iter().rev().fold(0u64, |a, x| a << 8 | u64::from(*x))));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(kind: u8, key: &str, value: &[u8]) -> Vec<u8> {
        let mut v = vec![kind];
        v.extend((key.len() as u32).to_le_bytes());
        v.extend(key.as_bytes());
        v.extend((value.len() as u32).to_le_bytes());
        v.extend(value);
        v
    }

    fn header(kdf: &[Vec<u8>]) -> Vec<u8> {
        let mut dict = vec![0u8, 1];
        kdf.iter().for_each(|i| dict.extend(i));
        dict.push(0);
        let mut h = MAGIC.to_vec();
        h.extend(0xB54B_FB67u32.to_le_bytes());
        h.extend(0x0004_0001u32.to_le_bytes());
        h.push(11);
        h.extend((dict.len() as u32).to_le_bytes());
        h.extend(dict);
        h.extend([0, 0, 0, 0, 0]);
        h
    }

    const MIB: u64 = 1024 * 1024;

    #[test]
    fn kdf_limits() {
        let ok = header(&[item(5, "M", &(64 * MIB).to_le_bytes()), item(5, "I", &3u64.to_le_bytes())]);
        assert_eq!(check(&ok, &IMPORT), Ok(()));
        let heavy = header(&[item(5, "M", &(8192 * MIB).to_le_bytes()), item(5, "I", &3u64.to_le_bytes())]);
        assert_eq!(check(&heavy, &IMPORT), Err(HeaderError::Heavy));
        assert_eq!(check(&heavy, &VAULT), Err(HeaderError::Heavy));
        let own = header(&[item(5, "M", &(4096 * MIB).to_le_bytes()), item(5, "I", &10u64.to_le_bytes())]);
        assert_eq!(check(&own, &VAULT), Ok(()));
        assert_eq!(check(&own, &IMPORT), Err(HeaderError::Heavy));
        assert_eq!(check(b"not a database", &VAULT), Err(HeaderError::Bad));
    }

    #[test]
    fn repeated_keys_are_rejected() {
        // Первое значение проходит проверку, а библиотека взяла бы второе.
        let twice = header(&[
            item(5, "M", &(64 * MIB).to_le_bytes()),
            item(5, "I", &3u64.to_le_bytes()),
            item(5, "M", &(1u64 << 45).to_le_bytes()),
        ]);
        assert_eq!(check(&twice, &IMPORT), Err(HeaderError::Bad));
        // То же для повтора всего поля заголовка.
        let mut field = header(&[item(5, "M", &(64 * MIB).to_le_bytes())]);
        let tail = field.split_off(field.len() - 5);
        let again = field[12..].to_vec();
        field.extend(again);
        field.extend(tail);
        assert_eq!(check(&field, &IMPORT), Err(HeaderError::Bad));
    }
}
