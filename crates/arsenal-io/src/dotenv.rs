//! Файлы .env: `export`, кавычки, комментарии, многострочные значения.
//!
//! Двойные кавычки понимают `\n \r \t \" \\ \$` и `` \` ``, одинарные сохраняют текст буквально, как в POSIX sh.

use std::collections::BTreeMap;

use arsenal_core::{
    model::{ENV_PREFIX, EntryView, Kind},
    vault::Vault,
};
use zeroize::Zeroizing;

use crate::{
    ImportItem, Input, Parsed, Source, base_name,
    common::{self, error_item, is_env_name, item, parsed},
    error::{Error, Result},
};

const MAX_ERRORS: usize = 1000;
const MAX_BYTES: usize = 8 * 1024 * 1024;

pub fn parse(input: &Input) -> Result<Parsed> {
    if input.bytes.len() > MAX_BYTES {
        return Err(Error::TooLarge("файл .env".into()));
    }
    let text = common::text(input.bytes)?;
    let mut main = item(Kind::Env);
    main.patch.title = common::some(base_name(input.file_name)).or(Some(".env".into()));
    let mut errors: Vec<ImportItem> = vec![];
    let mut empty = vec![];
    let mut rest = text.as_str();
    let mut line = 1;
    while !rest.is_empty() {
        let (result, tail) = statement(rest);
        match result {
            Ok(Some((name, value))) if value.is_empty() => empty.push(name.to_owned()),
            // Повтор имени: действует последнее значение, как в sh.
            Ok(Some((name, value))) => {
                main.patch.secrets.insert(format!("{ENV_PREFIX}{name}"), value);
            }
            Ok(None) => {}
            Err(e) => errors.push(error_item(Kind::Env, format!("Строка {line}"), e)),
        }
        if errors.len() > MAX_ERRORS {
            return Err(Error::Format("это не файл .env".into()));
        }
        line += rest[..rest.len() - tail.len()].matches('\n').count();
        rest = tail;
    }
    if !empty.is_empty() {
        main.note(&format!("Переменные без значения: {}", empty.join(", ")));
    }
    let plaintext = !main.patch.secrets.is_empty();
    let mut items = vec![];
    if plaintext || !empty.is_empty() {
        items.push(main);
    }
    items.append(&mut errors);
    Ok(Parsed { plaintext, ..parsed(Source::Dotenv, items) })
}

type Statement<'a> = std::result::Result<Option<(&'a str, Zeroizing<String>)>, &'static str>;

/// Разбирает одно присваивание и возвращает остаток текста.
fn statement(s: &str) -> (Statement<'_>, &str) {
    let (line, next) = s.split_once('\n').unwrap_or((s, ""));
    let body = line.trim();
    if body.is_empty() || body.starts_with('#') {
        return (Ok(None), next);
    }
    let body = body.strip_prefix("export").filter(|r| r.starts_with([' ', '\t'])).map_or(body, str::trim_start);
    let Some((name, _)) = body.split_once('=') else {
        return (Err("нет знака ="), next);
    };
    let name = name.trim();
    if !is_env_name(name) {
        return (Err("недопустимое имя переменной"), next);
    }
    // Значение в кавычках может продолжаться на следующих строках, поэтому ищем его в исходном тексте.
    let value = s.split_once('=').map_or("", |(_, v)| v).trim_start_matches([' ', '\t']);
    let Some(quote @ ('"' | '\'')) = value.chars().next() else {
        let v = value.lines().next().unwrap_or("");
        // Комментарий отделяется пробелом: в самом значении # допустим.
        let end = v.char_indices().find(|(i, c)| *c == '#' && (*i == 0 || v[..*i].ends_with([' ', '\t']))).map(|(i, _)| i);
        return (Ok(Some((name, Zeroizing::new(v[..end.unwrap_or(v.len())].trim().to_owned())))), next);
    };
    let mut out = Zeroizing::new(String::new());
    let mut chars = value[1..].char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            c if c == quote => {
                let after = &value[1 + i + 1..];
                let (tail, next) = after.split_once('\n').unwrap_or((after, ""));
                let tail = tail.trim();
                if !tail.is_empty() && !tail.starts_with('#') {
                    return (Err("лишний текст после кавычки"), next);
                }
                return (Ok(Some((name, out))), next);
            }
            '\\' if quote == '"' => match chars.next().map(|(_, c)| c) {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(c @ ('"' | '\\' | '$' | '`')) => out.push(c),
                Some(c) => out.extend(['\\', c]),
                None => break,
            },
            c => out.push(c),
        }
    }
    (Err("кавычка не закрыта"), next)
}

/// Собирает переменные `env.*` выбранных записей. Разные значения одного имени — ошибка, а не тихая потеря.
pub fn export(vault: &Vault, views: &[EntryView]) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(String::new());
    let mut seen: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    for e in views {
        let names: Vec<&str> = e.secrets.iter().filter_map(|n| n.strip_prefix(ENV_PREFIX)).collect();
        if names.is_empty() {
            continue;
        }
        out.push_str(&format!("# {}\n", e.title.replace(|c: char| c.is_control(), " ")));
        for name in names {
            let shell = !name.contains(['.', '-']);
            if !is_env_name(name) || !shell {
                return Err(Error::Invalid(format!("имя переменной не подходит для .env: {name}")));
            }
            let value = vault.secret(e.id, &format!("{ENV_PREFIX}{name}"))?;
            match seen.get(name) {
                Some(v) if *v == value => continue,
                Some(_) => {
                    return Err(Error::Invalid(format!("переменная {name} имеет разные значения в нескольких записях")));
                }
                None => {}
            }
            out.push_str(name);
            out.push('=');
            out.push_str(&quote(&value));
            out.push('\n');
            seen.insert(name.to_owned(), value);
        }
    }
    if seen.is_empty() {
        return Err(Error::Invalid("в выбранных записях нет переменных окружения".into()));
    }
    Ok(Zeroizing::new(out.as_bytes().to_vec()))
}

/// Простые значения без кавычек, остальные в одинарных; двойные только если внутри есть одинарная.
/// Результат одинаково читают sh, docker compose и обратный импорт.
fn quote(v: &str) -> Zeroizing<String> {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_./:@%+,=-".contains(c);
    Zeroizing::new(if !v.is_empty() && v.chars().all(plain) {
        v.to_owned()
    } else if !v.contains('\'') {
        format!("'{v}'")
    } else {
        let mut s = String::with_capacity(v.len() * 2);
        for c in v.chars() {
            if matches!(c, '"' | '\\' | '$' | '`') {
                s.push('\\');
            }
            s.push(c);
        }
        format!("\"{s}\"")
    })
}
