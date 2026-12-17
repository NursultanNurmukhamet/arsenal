//! Папка ~/.ssh: ключи и файл config, а также экспорт фрагмента config.

use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
    rc::Rc,
};

use arsenal_core::model::{EntryView, Kind, is_safe_ssh_word};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    ImportItem, Input, Parsed, Source, base_name,
    common::{self, Address, error_item, finish, has_plain_secrets, item, parse_address, parsed},
    error::{Error, Result, format},
    keys,
};

const MAX_FILES: usize = 2000;
const MAX_INCLUDES: usize = 200;
const MAX_INCLUDE_DEPTH: usize = 8;
const MAX_CONFIG: usize = 1024 * 1024;
const MAX_HOSTS: usize = 5_000;
const MAX_OPTIONS: usize = 20_000;
/// Предел шагов сравнения имён с шаблонами: иначе небольшой файл мог бы занять процессор на минуты.
const MAX_STEPS: u64 = 200_000_000;
const MAX_WORD: usize = 1024;
/// Параметры, которые нужны при импорте.
const USED: [&str; 6] = ["hostname", "user", "port", "identityfile", "proxyjump", "proxycommand"];

/// Условие `Host`: список шаблонов. Вложенный Include наследует условия внешнего файла.
type Cond = Rc<Vec<String>>;

struct Opt {
    conds: Vec<Cond>,
    name: String,
    values: Vec<String>,
}

#[derive(Default)]
struct Config {
    options: Vec<Opt>,
    /// Имена без шаблонов в порядке появления.
    aliases: Vec<(String, Vec<Cond>)>,
    errors: Vec<(String, &'static str)>,
    includes: usize,
    steps: Cell<u64>,
}

/// Читает файлы строго внутри папки.
struct Dir {
    root: PathBuf,
    given: PathBuf,
}

impl Dir {
    /// Канонический путь внутри папки; `None` для всего, что ведёт наружу, в том числе по ссылке.
    fn inside(&self, path: &Path) -> Option<PathBuf> {
        fs::canonicalize(path).ok().filter(|p| p.starts_with(&self.root))
    }

    /// Раскрывает `~`, `%d` и относительные пути config.
    fn resolve(&self, raw: &str) -> PathBuf {
        let raw = raw.replace('\\', "/");
        for prefix in ["~/", "%d/", "${HOME}/"] {
            if let Some(r) = raw.strip_prefix(prefix) {
                // Папку могли передать под другим именем (например, копию): ~/.ssh всегда означает её.
                return match r.strip_prefix(".ssh/") {
                    Some(r) => self.given.join(r),
                    None => self.given.parent().unwrap_or(&self.given).join(r),
                };
            }
        }
        self.given.join(raw)
    }

    fn read(&self, path: &Path, limit: usize) -> Option<Zeroizing<Vec<u8>>> {
        let path = self.inside(path)?;
        if !fs::metadata(&path).ok()?.is_file() {
            return None;
        }
        let mut out = Zeroizing::new(Vec::new());
        fs::File::open(path).ok()?.take(limit as u64 + 1).read_to_end(&mut out).ok()?;
        (out.len() <= limit).then_some(out)
    }

    /// Файлы по шаблону Include. Звёздочки допустимы только в имени файла.
    fn glob(&self, raw: &str) -> Vec<PathBuf> {
        let path = self.resolve(raw);
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return vec![];
        };
        if !name.contains(['*', '?']) {
            return vec![path.clone()];
        }
        let Some(dir) = path.parent().and_then(|d| self.inside(d)) else {
            return vec![];
        };
        let mut out: Vec<PathBuf> = fs::read_dir(dir)
            .into_iter()
            .flatten()
            .take(MAX_FILES)
            .flatten()
            .filter(|e| e.file_name().to_str().is_some_and(|n| !n.starts_with('.') && wildcard(name, n, &Cell::new(0))))
            .map(|e| e.path())
            .collect();
        out.sort();
        out
    }
}

/// Шаблон ssh с `*` и `?`, без учёта регистра и без рекурсии.
fn wildcard(pattern: &str, text: &str, steps: &Cell<u64>) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut i, mut j, mut star) = (0, 0, None);
    while j < t.len() {
        steps.set(steps.get() + 1);
        match p.get(i) {
            Some(b'*') => {
                star = Some((i, j));
                i += 1;
            }
            Some(c) if *c == b'?' || c.eq_ignore_ascii_case(&t[j]) => {
                i += 1;
                j += 1;
            }
            _ => match star {
                Some((si, sj)) => {
                    star = Some((si, sj + 1));
                    i = si + 1;
                    j = sj + 1;
                }
                None => return false,
            },
        }
    }
    p[i..].iter().all(|c| *c == b'*')
}

/// Слова строки config с учётом кавычек и обратной косой черты, как в OpenSSH 8.7 и новее.
fn words(line: &str) -> Option<Vec<String>> {
    let mut out = vec![];
    let mut chars = line.chars().peekable();
    loop {
        while chars.next_if(|c| c.is_whitespace()).is_some() {}
        if matches!(chars.peek(), None | Some('#')) {
            return Some(out);
        }
        let (mut word, mut quote) = (String::new(), None);
        while let Some(c) = chars.next() {
            let escapable = |n: &char| matches!(n, '"' | '\'' | '\\') || (quote.is_none() && *n == ' ');
            match (c, quote) {
                ('\\', _) if chars.peek().is_some_and(escapable) => word.extend(chars.next()),
                (c, Some(q)) if c == q => quote = None,
                ('"' | '\'', None) => quote = Some(c),
                (c, None) if c.is_whitespace() => break,
                (c, _) => word.push(c),
            }
        }
        if quote.is_some() {
            return None;
        }
        out.push(word);
    }
}

impl Config {
    fn read(&mut self, text: &str, name: &str, outer: &[Cond], dir: Option<&Dir>, depth: usize) -> Result<()> {
        // Блок Match не разбираем: его параметры пропускаются до следующего Host.
        let mut conds = Some(outer.to_vec());
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if self.options.len() + self.errors.len() > MAX_OPTIONS || self.aliases.len() > MAX_HOSTS {
                return Err(Error::TooLarge("config".into()));
            }
            let end = line.find(|c: char| c.is_whitespace() || c == '=').unwrap_or(line.len());
            let key = line[..end].to_lowercase();
            let rest = line[end..].trim_start();
            let rest = rest.strip_prefix('=').unwrap_or(rest);
            let Some(values) = words(rest).filter(|v| !v.is_empty()) else {
                self.errors.push((format!("{name}, строка {}", n + 1), "неверная строка config"));
                continue;
            };
            match key.as_str() {
                "host" => {
                    if values.len() > MAX_HOSTS || values.iter().any(|v| v.len() > MAX_WORD) {
                        return Err(Error::TooLarge("config".into()));
                    }
                    let patterns = Rc::new(values);
                    let mut c = outer.to_vec();
                    c.push(patterns.clone());
                    for alias in patterns.iter().filter(|p| !p.starts_with('!') && !p.contains(['*', '?'])) {
                        self.aliases.push((alias.clone(), c.clone()));
                    }
                    conds = Some(c);
                }
                "match" => conds = None,
                "include" => {
                    let (Some(conds), Some(dir)) = (&conds, dir) else {
                        continue;
                    };
                    for path in values.iter().flat_map(|v| dir.glob(v)) {
                        self.include(&path, conds, dir, depth)?;
                    }
                }
                _ => {
                    if let Some(conds) = conds.as_ref().filter(|_| USED.contains(&key.as_str())) {
                        self.options.push(Opt { conds: conds.clone(), name: key, values });
                    }
                }
            }
        }
        Ok(())
    }

    fn include(&mut self, path: &Path, conds: &[Cond], dir: &Dir, depth: usize) -> Result<()> {
        self.includes += 1;
        if depth >= MAX_INCLUDE_DEPTH || self.includes > MAX_INCLUDES {
            return Err(Error::TooLarge("слишком много вложенных Include в config".into()));
        }
        let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
        match dir.read(path, MAX_CONFIG).and_then(|b| common::text(&b).ok()) {
            Some(t) => self.read(&t, &name, conds, Some(dir), depth + 1)?,
            // Несуществующие файлы ssh молча пропускает.
            None if path.exists() => {
                self.errors.push((format!("Include {name}"), "файл вне папки .ssh или не читается"));
            }
            None => {}
        }
        Ok(())
    }

    /// После превышения предела шагов ничего не подходит, а `servers` возвращает ошибку.
    fn matches(&self, conds: &[Cond], alias: &str) -> bool {
        conds.iter().all(|patterns| {
            let mut ok = false;
            for p in patterns.iter() {
                self.steps.set(self.steps.get() + 1);
                if self.steps.get() > MAX_STEPS {
                    return false;
                }
                match p.strip_prefix('!') {
                    Some(p) if wildcard(p, alias, &self.steps) => return false,
                    Some(_) => {}
                    None => ok = ok || wildcard(p, alias, &self.steps),
                }
            }
            ok
        })
    }

    /// Действует первое подходящее значение, как в ssh.
    fn get(&self, alias: &str, name: &str) -> Option<&Opt> {
        self.options.iter().find(|o| o.name == name && self.matches(&o.conds, alias))
    }

    /// Элементы серверов; `base` — сколько элементов стоит перед ними.
    /// `key` находит ключ по пути из IdentityFile.
    fn servers(&self, base: usize, key: impl Fn(&str) -> Option<usize>) -> Result<Vec<ImportItem>> {
        let mut items: Vec<ImportItem> = vec![];
        // Несколько имён одного сервера дают одну запись.
        let mut by_alias: HashMap<String, usize> = HashMap::new();
        let mut by_address: HashMap<(String, String, String), usize> = HashMap::new();
        let mut jumps: Vec<(usize, String)> = vec![];
        for (alias, conds) in &self.aliases {
            // Имя мог исключить тот же блок (`Host a !a`) или внешний Include.
            if by_alias.contains_key(&alias.to_lowercase()) || !self.matches(conds, alias) {
                continue;
            }
            let first = |n: &str| self.get(alias, n).and_then(|o| o.values.first()).map(String::as_str);
            let host = first("hostname").map_or_else(|| alias.clone(), |h| tokens(h, alias));
            let user = first("user").unwrap_or("").to_owned();
            let port = first("port").filter(|p| *p != "22").unwrap_or("").to_owned();
            let address = (host.to_lowercase(), user.clone(), port.clone());
            if let Some(n) = by_address.get(&address) {
                by_alias.insert(alias.to_lowercase(), *n);
                continue;
            }
            let n = items.len();
            let mut i = item(Kind::Server);
            i.patch.title = Some(alias.clone());
            i.patch.username = common::some(&user);
            i.attr("host", &host);
            i.attr("port", &port);
            let identities = self.options.iter().filter(|o| o.name == "identityfile" && self.matches(&o.conds, alias));
            for path in identities.filter_map(|o| o.values.first()).filter(|p| !p.eq_ignore_ascii_case("none")) {
                let path = path.replace("%r", &user).replace("%h", &host);
                match key(&path) {
                    Some(k) => i.key_ref = i.key_ref.or(Some(k)),
                    None => i.note(&format!("IdentityFile: {path}")),
                }
            }
            if let Some(j) = first("proxyjump") {
                if !j.eq_ignore_ascii_case("none") {
                    jumps.push((n, tokens(j, alias)));
                }
            } else if let Some(o) = self.get(alias, "proxycommand") {
                i.note(&format!("ProxyCommand: {}", o.values.join(" ")));
            }
            by_alias.insert(alias.to_lowercase(), n);
            by_address.insert(address, n);
            items.push(i);
        }
        for (n, spec) in jumps {
            if !link_jump(n, &spec, &mut items, &mut by_alias) {
                items[n].error = Some("недопустимый адрес ProxyJump".into());
            }
        }
        if self.steps.get() > MAX_STEPS {
            return Err(Error::TooLarge("config".into()));
        }
        items.extend(self.errors.iter().map(|(t, e)| error_item(Kind::Server, t.as_str(), *e)));
        for i in &mut items {
            i.jump_ref = i.jump_ref.map(|j| j + base);
        }
        Ok(items)
    }
}

/// Записывает цепочку ProxyJump. В `a,b` к серверу ведёт последний узел, а к нему — предыдущий.
/// Возвращает false, если адрес узла недопустим.
pub fn link_jump(from: usize, spec: &str, items: &mut Vec<ImportItem>, by_alias: &mut HashMap<String, usize>) -> bool {
    let mut at = from;
    for hop in spec.split(',').rev() {
        let hop = hop.trim();
        let Some(next) = jump_item(hop.strip_prefix("ssh://").unwrap_or(hop), items, by_alias) else {
            return false;
        };
        if items[at].jump_ref.is_none() && next != at {
            items[at].jump_ref = Some(next);
        }
        at = next;
    }
    true
}

/// Находит узел среди уже известных серверов или добавляет новый.
fn jump_item(hop: &str, items: &mut Vec<ImportItem>, by_alias: &mut HashMap<String, usize>) -> Option<usize> {
    if let Some(n) = by_alias.get(&hop.to_lowercase()) {
        return Some(*n);
    }
    let a = parse_address(hop)?;
    if let Some(n) = by_alias.get(&a.host.to_lowercase()) {
        let i = &items[*n];
        let port = a.port.filter(|p| *p != 22).map(|p| p.to_string());
        let same_user = a.user.is_none() || a.user == i.patch.username;
        if same_user && (a.port.is_none() || port.as_ref() == i.patch.attrs.get("port")) {
            return Some(*n);
        }
    }
    let mut i = item(Kind::Server);
    i.patch.title = Some(a.host.clone());
    i.server_from(&a);
    items.push(i);
    by_alias.insert(hop.to_lowercase(), items.len() - 1);
    Some(items.len() - 1)
}

/// Подстановки `%h`, `%n` и `%%` в HostName и ProxyJump.
fn tokens(v: &str, alias: &str) -> String {
    let mut out = String::new();
    let mut chars = v.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, chars.peek()) {
            ('%', Some('h' | 'n')) => {
                chars.next();
                out.push_str(alias);
            }
            ('%', Some('%')) => {
                chars.next();
                out.push('%');
            }
            _ => out.push(c),
        }
    }
    out
}

/// Читает папку с ключами и файлом config. За пределы папки не выходит, даже по символическим ссылкам.
pub fn parse_ssh_dir(dir: &Path, passphrase: Option<&str>) -> Result<Parsed> {
    let dir = Dir { root: fs::canonicalize(dir)?, given: dir.to_path_buf() };
    let mut items = vec![];
    let mut index: HashMap<PathBuf, usize> = HashMap::new();
    let mut plaintext = false;
    for path in files(&dir)? {
        let Some(data) = dir.read(&path, keys::MAX_KEY).filter(|d| keys::looks_like_key(d)) else {
            continue;
        };
        let name = path.strip_prefix(&dir.root).unwrap_or(&path).to_string_lossy().replace('\\', "/");
        let mut i = item(Kind::SshKey);
        i.patch.title = Some(name);
        match std::str::from_utf8(&data) {
            Ok(text) => {
                let key = keys::import(text, passphrase);
                plaintext |= !key.encrypted;
                i.patch.notes = key.comment().map(str::to_owned);
                key.fill(&mut i);
            }
            Err(_) => i.error = Some("ключ повреждён".into()),
        }
        index.insert(path, items.len());
        items.push(i);
    }
    if let Some(text) = dir.read(&dir.given.join("config"), MAX_CONFIG) {
        let mut config = Config::default();
        config.read(&common::text(&text)?, "config", &[], Some(&dir), 0)?;
        let find = |raw: &str| {
            let raw = raw.strip_suffix(".pub").unwrap_or(raw);
            index.get(&dir.inside(&dir.resolve(raw))?).copied()
        };
        let servers = config.servers(items.len(), find)?;
        items.extend(servers);
    }
    let mut p = Parsed { plaintext, ..parsed(Source::SshDir, items) };
    finish(&mut p);
    Ok(p)
}

/// Канонические пути обычных файлов папки и подпапок до третьего уровня.
fn files(dir: &Dir) -> Result<Vec<PathBuf>> {
    let mut out = vec![];
    let mut seen = HashSet::new();
    let mut queue = vec![(dir.root.clone(), 0)];
    let mut visited = 0;
    while let Some((d, depth)) = queue.pop() {
        let Ok(list) = fs::read_dir(&d) else { continue };
        for e in list.flatten() {
            visited += 1;
            if visited > MAX_FILES {
                return Err(Error::TooLarge("в папке слишком много файлов".into()));
            }
            let Some(path) = dir.inside(&e.path()) else {
                continue;
            };
            if !seen.insert(path.clone()) {
                continue;
            }
            if path.is_dir() && depth < 3 {
                queue.push((path, depth + 1));
            } else if path.is_file() {
                out.push(path);
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Один файл: приватный ключ или config без Include.
pub fn parse_file(input: &Input) -> Result<Parsed> {
    if keys::looks_like_key(input.bytes) {
        return key_file(input, Source::SshDir);
    }
    if input.bytes.len() > MAX_CONFIG {
        return Err(Error::TooLarge("config".into()));
    }
    let mut config = Config::default();
    config.read(&common::text(input.bytes)?, "config", &[], None, 0)?;
    Ok(parsed(Source::SshDir, config.servers(0, |_| None)?))
}

pub fn key_file(input: &Input, source: Source) -> Result<Parsed> {
    let text = common::text(input.bytes)?;
    if !keys::looks_like_key(text.as_bytes()) {
        return Err(format("это не приватный ключ"));
    }
    let key = keys::import(&text, input.password);
    let mut i = item(Kind::SshKey);
    let name = base_name(input.file_name);
    i.patch.title = common::some(name.strip_suffix(".ppk").unwrap_or(name));
    i.patch.notes = key.comment().map(str::to_owned);
    key.fill(&mut i);
    let items = vec![i];
    let plaintext = !key.encrypted && has_plain_secrets(&items);
    Ok(Parsed { plaintext, ..parsed(source, items) })
}

/// Адрес сервера, если все его части безопасны для командной строки ssh.
pub fn address(e: &EntryView) -> Option<Address> {
    let host = e.attrs.get("host").filter(|h| e.kind == Kind::Server && !h.is_empty())?;
    let port = match e.attrs.get("port") {
        Some(p) => Some(p.parse().ok().filter(|p: &u16| *p > 0)?),
        None => None,
    };
    if !is_safe_ssh_word(host) || !is_safe_ssh_word(&e.username) || host.contains('@') {
        return None;
    }
    Some(Address { user: common::some(&e.username), host: host.clone(), port })
}

/// `[user@]host[:port]` для ProxyJump; IPv6 в скобках.
pub fn hop(a: &Address) -> Option<String> {
    let risky = |s: &str| s.contains(['%', '$', '\\', '[', ']']);
    if risky(&a.host) || a.user.as_deref().is_some_and(|u| risky(u) || u.contains([':', '@'])) {
        return None;
    }
    let user = a.user.as_ref().map(|u| format!("{u}@")).unwrap_or_default();
    let host = if a.host.contains(':') { format!("[{}]", a.host) } else { a.host.clone() };
    Some(format!("{user}{host}{}", a.port.map(|p| format!(":{p}")).unwrap_or_default()))
}

pub fn uri(e: &EntryView) -> Option<String> {
    Some(format!("ssh://{}", hop(&address(e)?)?))
}

/// Имя сервера для `Host`: только ASCII, кириллица пишется латиницей.
/// ssh в macOS принимает часть байтов UTF-8 (буквы от «р» до «я») за управляющие символы и отвергает такое имя.
pub fn ssh_alias(title: &str) -> String {
    const FROM: &str = "абвгдеёжзийклмнопрстуфхцчшщъыьэюяәғқңөұүһі";
    const TO: [&str; 42] = [
        "a", "b", "v", "g", "d", "e", "e", "zh", "z", "i", "y", "k", "l", "m", "n", "o", "p", "r", "s", "t", "u", "f", "kh",
        "ts", "ch", "sh", "shch", "", "y", "", "e", "yu", "ya", "a", "g", "q", "n", "o", "u", "u", "h", "i",
    ];
    let mut out = String::with_capacity(title.len());
    for c in title.trim().chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
            out.push(c);
            continue;
        }
        let lower = c.to_lowercase().next().unwrap_or(c);
        match FROM.chars().position(|f| f == lower) {
            Some(n) if lower != c => {
                let mut letters = TO[n].chars();
                out.extend(letters.next().map(|l| l.to_ascii_uppercase()));
                out.extend(letters);
            }
            Some(n) => out.push_str(TO[n]),
            None => out.push('-'),
        }
    }
    out
}

/// Короткие имена серверов для config и инвентаря: безопасные и без повторов.
pub fn aliases(views: &[&EntryView]) -> HashMap<Uuid, String> {
    let mut used = HashSet::new();
    let mut out = HashMap::new();
    for e in views {
        let name = ssh_alias(&e.title);
        let name = match name.trim_matches(['-', '.']) {
            "" => "server",
            n => n,
        };
        let mut unique = name.to_owned();
        let mut n = 2;
        while !used.insert(unique.to_lowercase()) {
            unique = format!("{name}-{n}");
            n += 1;
        }
        out.insert(e.id, unique);
    }
    out
}

/// Текст комментария без переводов строк.
pub fn comment(text: &str) -> String {
    text.replace(|c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'), " ")
}

/// Фрагмент ssh config. Ключей в нём нет: их отдаёт агент Arsenal.
/// Серверы с небезопасными значениями пропускаются и перечисляются в комментариях.
pub fn export(views: &[EntryView], all: &[EntryView]) -> Result<Zeroizing<Vec<u8>>> {
    let servers: Vec<&EntryView> = views.iter().filter(|e| e.kind == Kind::Server).collect();
    if servers.is_empty() {
        return Err(Error::Invalid("среди выбранных записей нет серверов".into()));
    }
    // `%` в User раскрывается по-разному в разных версиях ssh.
    let usable = |e: &EntryView| address(e).filter(|a| !a.user.as_deref().unwrap_or("").contains('%'));
    let written: Vec<&EntryView> = servers.iter().copied().filter(|e| usable(e).is_some()).collect();
    let names = aliases(&written);
    let mut out = String::from("# Создано Arsenal\n");
    for e in servers {
        let title = comment(&e.title);
        let (Some(a), Some(alias)) = (usable(e), names.get(&e.id)) else {
            out.push_str(&format!("\n# Пропущено, недопустимый адрес или пользователь: {title}\n"));
            continue;
        };
        out.push('\n');
        if *alias != e.title {
            out.push_str(&format!("# {title}\n"));
        }
        out.push_str(&format!("Host {alias}\n    HostName {}\n", a.host.replace('%', "%%")));
        if let Some(u) = &a.user {
            // Двойную обратную черту ssh сворачивает в одну.
            let u = if u.contains("\\\\") { u.replace('\\', "\\\\") } else { u.clone() };
            out.push_str(&format!("    User {u}\n"));
        }
        if let Some(p) = a.port {
            out.push_str(&format!("    Port {p}\n"));
        }
        if let Some(id) = e.attrs.get("jump").and_then(|j| Uuid::parse_str(j).ok()).filter(|id| *id != e.id) {
            let outside = || hop(&address(all.iter().find(|x| x.id == id)?)?);
            match names.get(&id).cloned().or_else(outside) {
                Some(t) => out.push_str(&format!("    ProxyJump {t}\n")),
                None => out.push_str("    # Промежуточный сервер удалён или имеет недопустимый адрес\n"),
            }
        }
    }
    Ok(Zeroizing::new(out.into_bytes()))
}
