//! KeePass 2 XML (незашифрованный экспорт).

use std::{collections::HashMap, io::Read};

use chrono::{DateTime, Utc};
use quick_xml::{Reader, events::Event};
use zeroize::Zeroizing;

use crate::{
    Input, MAX_TEXT, Parsed, Source,
    common::{self, RawEntry, RawField, from_keepass, parsed},
    crypto::unb64,
    error::{Error, Result, format},
};

const MAX_DEPTH: usize = 128;
const MAX_NODES: usize = 4_000_000;

#[derive(Default)]
struct Node {
    name: String,
    attrs: Vec<(String, String)>,
    text: Zeroizing<String>,
    children: Vec<Node>,
}

impl Node {
    fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }
    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> {
        self.children.iter().filter(move |c| c.name == name)
    }
    fn value(&self, name: &str) -> &str {
        self.child(name).map_or("", |c| c.text.as_str())
    }
    fn flag(&self, attr: &str) -> bool {
        self.attrs.iter().any(|(n, v)| n == attr && v.eq_ignore_ascii_case("true"))
    }
}

/// Дерево с ограничением глубины и числа узлов. DTD запрещён, поэтому сущности раскрываются только встроенные.
fn tree(text: &str) -> Result<Node> {
    let bad = || format("XML");
    let mut reader = Reader::from_str(text);
    let mut stack = vec![Node::default()];
    let mut nodes = 0;
    let open = |e: &quick_xml::events::BytesStart| -> Result<Node> {
        let mut n = Node { name: e.local_name().into_inner().to_owned(), ..Node::default() };
        // Проверка повторов в quick-xml квадратичная, поэтому вместо неё короткий предел числа атрибутов.
        for a in e.attributes().with_checks(false) {
            let a = a.map_err(|_| bad())?;
            if n.attrs.len() >= 16 {
                return Err(bad());
            }
            n.attrs.push((a.key.local_name().into_inner().to_owned(), a.value.into_owned()));
        }
        Ok(n)
    };
    loop {
        match reader.read_event().map_err(|_| bad())? {
            ev @ (Event::Start(_) | Event::Empty(_)) => {
                nodes += 1;
                if stack.len() > MAX_DEPTH || nodes > MAX_NODES {
                    return Err(Error::TooLarge("слишком сложный XML".into()));
                }
                match ev {
                    Event::Start(e) => stack.push(open(&e)?),
                    Event::Empty(e) => stack.last_mut().ok_or_else(bad)?.children.push(open(&e)?),
                    _ => {}
                }
            }
            Event::End(_) => {
                let n = stack.pop().ok_or_else(bad)?;
                stack.last_mut().ok_or_else(bad)?.children.push(n);
            }
            Event::Text(t) => stack.last_mut().ok_or_else(bad)?.text.push_str(&t.xml10_content()),
            Event::CData(t) => stack.last_mut().ok_or_else(bad)?.text.push_str(&t.xml10_content()),
            Event::GeneralRef(r) => {
                let c = match r.resolve_char_ref().map_err(|_| bad())? {
                    Some(c) => c,
                    None => match &*r.xml10_content() {
                        "amp" => '&',
                        "lt" => '<',
                        "gt" => '>',
                        "quot" => '"',
                        "apos" => '\'',
                        _ => return Err(bad()),
                    },
                };
                stack.last_mut().ok_or_else(bad)?.text.push(c);
            }
            Event::DocType(_) => return Err(Error::Unsupported("XML с DTD".into())),
            Event::Eof => break,
            _ => {}
        }
    }
    if stack.len() != 1 {
        return Err(bad());
    }
    stack.pop().ok_or_else(bad)
}

pub fn parse(input: &Input) -> Result<Parsed> {
    let text = common::text(input.bytes)?;
    let doc = tree(&text)?;
    let file = doc.child("KeePassFile").ok_or_else(|| format("это не экспорт KeePass 2 XML"))?;
    let root = file.child("Root").and_then(|r| r.child("Group")).ok_or_else(|| format("это не экспорт KeePass 2 XML"))?;
    let meta = file.child("Meta");
    let trash = meta.map_or("", |m| m.value("RecycleBinUUID")).trim();
    let mut pool: HashMap<&str, &Node> = HashMap::new();
    for b in meta.and_then(|m| m.child("Binaries")).into_iter().flat_map(|m| m.all("Binary")) {
        if let Some((_, id)) = b.attrs.iter().find(|(n, _)| n == "ID") {
            pool.entry(id).or_insert(b);
        }
    }
    // Общий предел на распакованные вложения: одно вложение могут упомянуть много раз.
    let mut budget = MAX_TEXT;
    let mut out = vec![];
    let mut queue = vec![(root, vec![])];
    while let Some((group, path)) = queue.pop() {
        for e in group.all("Entry") {
            out.push(entry(e, &path, &pool, &mut budget));
        }
        for g in group.all("Group") {
            if trash.is_empty() || g.value("UUID").trim() != trash {
                let mut p = path.clone();
                p.push(g.value("Name").trim().to_owned());
                queue.push((g, p));
            }
        }
    }
    let items = from_keepass(out)?;
    let plaintext = common::has_plain_secrets(&items);
    Ok(Parsed { plaintext, ..parsed(Source::KeepassXml, items) })
}

fn entry(e: &Node, path: &[String], pool: &HashMap<&str, &Node>, budget: &mut usize) -> RawEntry {
    let mut r = RawEntry { group: path.to_vec(), ..RawEntry::default() };
    r.id = unb64(e.value("UUID"))
        .ok()
        .and_then(|b| uuid::Uuid::from_slice(&b).ok())
        .map_or_else(|| e.value("UUID").trim().to_owned(), |u| u.to_string());
    r.tags = e.value("Tags").split([';', ',', '\t']).map(str::to_owned).collect();
    if let Some(t) = e.child("Times").filter(|t| common::truthy(t.value("Expires"))) {
        r.expires = time(t.value("ExpiryTime"));
    }
    for s in e.all("String") {
        let Some(v) = s.child("Value") else { continue };
        if v.flag("Protected") {
            r.error = Some("значение зашифровано; экспортируйте базу в XML заново".into());
            continue;
        }
        let name = s.value("Key").trim().to_owned();
        r.fields.push(RawField { name, value: v.text.clone(), protected: v.flag("ProtectInMemory") });
    }
    for b in e.all("Binary") {
        let Some(v) = b.child("Value") else { continue };
        let name = b.value("Key").trim().to_owned();
        let source = match v.attrs.iter().find(|(n, _)| n == "Ref") {
            Some((_, id)) => pool.get(id.as_str()).copied(),
            None => Some(v),
        };
        match source.map(|s| binary(s, budget)) {
            Some(Ok(data)) => r.attachments.push((name, data)),
            // KeePassXC не пишет в XML содержимое вложений баз KDBX 4.
            None => r.missing.push(name),
            Some(Err(_)) => r.error = Some("вложение повреждено или слишком большое".into()),
        }
    }
    r
}

fn binary(n: &Node, budget: &mut usize) -> Result<Zeroizing<Vec<u8>>> {
    let raw = Zeroizing::new(unb64(&n.text)?);
    let data = if n.flag("Compressed") {
        let mut out = Zeroizing::new(Vec::new());
        flate2::read::GzDecoder::new(raw.as_slice())
            .take(*budget as u64 + 1)
            .read_to_end(&mut out)
            .map_err(|_| format("вложение"))?;
        out
    } else {
        raw
    };
    *budget = budget.checked_sub(data.len()).ok_or_else(|| Error::TooLarge("вложения".into()))?;
    Ok(data)
}

/// ISO 8601 или, как внутри KDBX4, секунды от 0001-01-01 в Base64.
fn time(s: &str) -> Option<DateTime<Utc>> {
    common::date(s).or_else(|| {
        let b: [u8; 8] = unb64(s).ok()?.try_into().ok()?;
        DateTime::from_timestamp(i64::from_le_bytes(b).checked_sub(62_135_596_800)?, 0)
    })
}
