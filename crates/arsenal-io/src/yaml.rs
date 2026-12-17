//! YAML поверх событий saphyr-parser с ограничением глубины и объёма.
//!
//! Псевдонимы раскрываются копированием, и каждая копия расходует общий лимит,
//! поэтому «бомба» из вложенных псевдонимов останавливается сразу.

use std::collections::HashMap;

use saphyr_parser::{Event, Parser, ScalarStyle};

use crate::error::{Error, Result, format};

const MAX_DEPTH: usize = 64;
const MAX_NODES: usize = 500_000;
const MAX_TEXT: usize = 32 * 1024 * 1024;

#[derive(Clone)]
pub enum Yaml {
    Null,
    Text(String),
    /// Значение с тегом `!vault`: зашифровано ansible-vault.
    Vault,
    List(Vec<Yaml>),
    Map(Vec<(String, Yaml)>),
}

impl Yaml {
    pub fn get(&self, key: &str) -> Option<&Yaml> {
        self.map().iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn map(&self) -> &[(String, Yaml)] {
        match self {
            Yaml::Map(m) => m,
            _ => &[],
        }
    }
}

struct Built {
    value: Yaml,
    nodes: usize,
    text: usize,
    depth: usize,
}

struct Frame {
    anchor: usize,
    map: bool,
    items: Vec<Built>,
}

fn scalar(text: &str, plain: bool) -> Yaml {
    if plain && matches!(text, "" | "~" | "null" | "Null" | "NULL") { Yaml::Null } else { Yaml::Text(text.to_owned()) }
}

fn close(f: Frame) -> Result<Built> {
    let (nodes, text) = f.items.iter().fold((1, 0), |(n, t), b| (n + b.nodes, t + b.text));
    let depth = 1 + f.items.iter().map(|b| b.depth).max().unwrap_or(0);
    let mut values = f.items.into_iter().map(|b| b.value);
    let value = if f.map {
        let mut out: Vec<(String, Yaml)> = vec![];
        let mut merged = vec![];
        while let (Some(k), Some(v)) = (values.next(), values.next()) {
            match k {
                Yaml::Text(k) if k == "<<" => match v {
                    Yaml::Map(m) => merged.extend(m),
                    Yaml::List(l) => l.into_iter().for_each(|v| {
                        if let Yaml::Map(m) = v {
                            merged.extend(m)
                        }
                    }),
                    _ => return Err(format("YAML")),
                },
                Yaml::Text(k) => out.push((k, v)),
                Yaml::Null => out.push((String::new(), v)),
                _ => return Err(format("YAML: сложные ключи не поддерживаются")),
            }
        }
        // Собственные ключи важнее слитых через `<<`.
        let mut known: std::collections::HashSet<String> = out.iter().map(|(k, _)| k.clone()).collect();
        out.extend(merged.into_iter().filter(|(k, _)| known.insert(k.clone())));
        Yaml::Map(out)
    } else {
        Yaml::List(values.collect())
    };
    Ok(Built { value, nodes, text, depth })
}

/// Первый документ потока.
pub fn parse(text: &str) -> Result<Yaml> {
    let limit = || Error::TooLarge("слишком сложный YAML".into());
    let mut anchors: HashMap<usize, Built> = HashMap::new();
    let mut stack: Vec<Frame> = vec![];
    let (mut nodes, mut bytes, mut kept) = (0usize, 0usize, (0usize, 0usize));
    for event in Parser::new_from_str(text) {
        let (event, _) = event.map_err(|_| format("YAML"))?;
        let (built, anchor) = match event {
            Event::Scalar(v, style, anchor, tag) => {
                let value = match &tag {
                    Some(t) if t.suffix.ends_with("vault") && !t.is_yaml_core_schema() => Yaml::Vault,
                    _ => scalar(&v, style == ScalarStyle::Plain && tag.is_none()),
                };
                (Built { value, nodes: 1, text: v.len(), depth: 1 }, anchor)
            }
            Event::SequenceStart(anchor, ..) | Event::MappingStart(anchor, ..) => {
                if stack.len() >= MAX_DEPTH {
                    return Err(limit());
                }
                stack.push(Frame { anchor, map: matches!(event, Event::MappingStart(..)), items: vec![] });
                continue;
            }
            Event::SequenceEnd | Event::MappingEnd => {
                let f = stack.pop().ok_or_else(|| format("YAML"))?;
                // Содержимое уже посчитано при добавлении.
                nodes -= f.items.iter().map(|b| b.nodes).sum::<usize>();
                bytes -= f.items.iter().map(|b| b.text).sum::<usize>();
                let anchor = f.anchor;
                (close(f)?, anchor)
            }
            Event::Alias(id) => {
                let a = anchors.get(&id).ok_or_else(|| format("YAML: неизвестный псевдоним"))?;
                if nodes + a.nodes > MAX_NODES || bytes + a.text > MAX_TEXT || stack.len() + a.depth > MAX_DEPTH {
                    return Err(limit());
                }
                (Built { value: a.value.clone(), nodes: a.nodes, text: a.text, depth: a.depth }, 0)
            }
            Event::DocumentEnd => break,
            _ => continue,
        };
        nodes += built.nodes;
        bytes += built.text;
        if nodes > MAX_NODES || bytes > MAX_TEXT {
            return Err(limit());
        }
        if anchor > 0 {
            // Сохранённая копия тоже занимает память.
            kept = (kept.0 + built.nodes, kept.1 + built.text);
            if kept.0 > MAX_NODES || kept.1 > MAX_TEXT {
                return Err(limit());
            }
            let copy = Built { value: built.value.clone(), nodes: built.nodes, text: built.text, depth: built.depth };
            anchors.insert(anchor, copy);
        }
        match stack.last_mut() {
            Some(f) => f.items.push(built),
            None => return Ok(built.value),
        }
    }
    Err(format("YAML пуст"))
}
