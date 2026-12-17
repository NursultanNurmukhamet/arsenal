//! VPN-конфигурации: WireGuard (.conf) и OpenVPN (.ovpn).
//!
//! Конфиг целиком хранится в защищённом поле `config`: в нём закрытые ключи. В открытые поля
//! попадают только тип и адрес сервера, чтобы запись было видно в списке и поиске.

use crate::error::{ApiError, Result};

/// Имя защищённого поля с конфигом.
pub const CONFIG: &str = "config";
/// Конфиги VPN маленькие; ограничение защищает от случайно выбранного большого файла.
pub const MAX_CONFIG: u64 = 256 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub struct Parsed {
    /// `WireGuard` или `OpenVPN`.
    pub kind: &'static str,
    /// Адрес сервера: `host:port`.
    pub server: String,
}

/// Узнаёт тип конфига и адрес сервера. Ошибка, если файл не похож ни на WireGuard, ни на OpenVPN.
pub fn parse(text: &str) -> Result<Parsed> {
    if text.contains('\0') {
        return Err(ApiError::invalid("это не текстовый файл конфигурации"));
    }
    let lines = || text.lines().map(str::trim).filter(|l| !l.starts_with('#') && !l.starts_with(';'));
    let has_section = |name: &str| lines().any(|l| l.eq_ignore_ascii_case(name));
    if has_section("[Interface]") {
        if !lines().any(|l| key_of(l).is_some_and(|k| k.eq_ignore_ascii_case("PrivateKey"))) {
            return Err(ApiError::invalid("в конфиге WireGuard нет PrivateKey"));
        }
        let server = lines()
            .filter_map(|l| key_of(l).filter(|k| k.eq_ignore_ascii_case("Endpoint")).map(|_| value_of(l)))
            .next()
            .unwrap_or_default();
        return Ok(Parsed { kind: "WireGuard", server });
    }
    let mut remote = lines().filter_map(|l| {
        let mut words = l.split_whitespace();
        words.next().filter(|w| w.eq_ignore_ascii_case("remote"))?;
        let host = words.next()?;
        Some(match words.next().filter(|p| p.parse::<u16>().is_ok()) {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        })
    });
    let openvpn = lines().any(|l| {
        let first = l.split_whitespace().next().unwrap_or("");
        ["client", "dev", "proto", "remote", "<ca>", "auth-user-pass"].iter().any(|k| first.eq_ignore_ascii_case(k))
    });
    if openvpn {
        return Ok(Parsed { kind: "OpenVPN", server: remote.next().unwrap_or_default() });
    }
    Err(ApiError::invalid("файл не похож на конфигурацию WireGuard или OpenVPN"))
}

/// Читает и проверяет файл конфига.
pub fn read(path: &std::path::Path) -> Result<(zeroize::Zeroizing<String>, Parsed)> {
    if std::fs::metadata(path)?.len() > MAX_CONFIG {
        return Err(ApiError::invalid("файл больше 256 КБ, это не похоже на конфиг VPN"));
    }
    let text = zeroize::Zeroizing::new(
        String::from_utf8(std::fs::read(path)?).map_err(|_| ApiError::invalid("конфиг должен быть текстом в UTF-8"))?,
    );
    let parsed = parse(&text)?;
    Ok((text, parsed))
}

fn key_of(line: &str) -> Option<&str> {
    line.split_once('=').map(|(k, _)| k.trim())
}

fn value_of(line: &str) -> String {
    line.split_once('=').map_or("", |(_, v)| v.trim()).to_owned()
}

/// Имя файла при сохранении: из названия записи, без символов, запрещённых в именах файлов.
pub fn file_name(title: &str, kind: &str) -> String {
    let clean: String = title.chars().map(|c| if c.is_alphanumeric() || "-_. ".contains(c) { c } else { '_' }).collect();
    let stem = clean.trim_matches(|c: char| c == '.' || c == '_' || c.is_whitespace());
    let stem = if stem.is_empty() { "vpn" } else { stem };
    format!("{stem}.{}", if kind == "OpenVPN" { "ovpn" } else { "conf" })
}

#[cfg(test)]
mod tests {
    use super::*;

    const WG: &str = "[Interface]\nPrivateKey = aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28=\nAddress = 10.8.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = cGVlcg==\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0\n";
    const OVPN: &str = "client\ndev tun\nproto udp\n# remote old.example.com 1194\nremote vpn.example.org 1194\nauth-user-pass\n<ca>\n-----BEGIN CERTIFICATE-----\n</ca>\n";

    #[test]
    fn recognises_configs() {
        assert_eq!(parse(WG).unwrap(), Parsed { kind: "WireGuard", server: "vpn.example.com:51820".into() });
        assert_eq!(parse(OVPN).unwrap(), Parsed { kind: "OpenVPN", server: "vpn.example.org:1194".into() });
        assert_eq!(parse("client\nremote 203.0.113.5\n").unwrap().server, "203.0.113.5");
        assert_eq!(parse("[interface]\nprivatekey=abc\n").unwrap(), Parsed { kind: "WireGuard", server: String::new() });
    }

    #[test]
    fn refuses_other_files() {
        for bad in ["", "hello world", "[Interface]\nAddress = 10.0.0.1/32\n", "PK\0\u{3}\u{4}", "{\"json\": true}"] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn safe_file_names() {
        assert_eq!(file_name("Офис / Алматы", "WireGuard"), "Офис _ Алматы.conf");
        assert_eq!(file_name("../..", "OpenVPN"), "vpn.ovpn");
        assert_eq!(file_name("home", "OpenVPN"), "home.ovpn");
    }
}
