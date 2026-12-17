//! Инвентарь Ansible: разбор INI и YAML, экспорт YAML без секретов.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use arsenal_core::model::{EntryView, Kind};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    Input, Parsed, Source,
    common::{self, PASSWORD, error_item, has_plain_secrets, item, parsed},
    error::{Error, Result, format},
    ssh_config::{address, aliases, comment, hop, link_jump},
    yaml::{self, Yaml},
};

const MAX_HOSTS: usize = 10_000;
const MAX_GROUPS: usize = 10_000;
/// Предел числа значений после наследования переменных групп.
const MAX_VALUES: usize = 1_000_000;
const MAX_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone)]
enum Var {
    Text(String),
    Vault,
}

type Vars = BTreeMap<String, Var>;

#[derive(Default)]
struct Group {
    vars: Vars,
    children: BTreeSet<usize>,
    hosts: Vec<usize>,
}

#[derive(Default)]
struct Inventory {
    names: Vec<String>,
    groups: Vec<Group>,
    group_index: HashMap<String, usize>,
    hosts: Vec<(String, Vars)>,
    host_index: HashMap<String, usize>,
    errors: Vec<(String, &'static str)>,
}

impl Inventory {
    fn group(&mut self, name: &str) -> Result<usize> {
        if let Some(n) = self.group_index.get(name) {
            return Ok(*n);
        }
        if self.groups.len() >= MAX_GROUPS {
            return Err(Error::TooLarge("слишком много групп".into()));
        }
        self.group_index.insert(name.to_owned(), self.groups.len());
        self.names.push(name.to_owned());
        self.groups.push(Group::default());
        Ok(self.groups.len() - 1)
    }

    /// Добавляет хосты по шаблону, раскрывая диапазоны.
    fn host(&mut self, pattern: &str, group: usize, vars: &Vars) -> Result<()> {
        for name in expand(pattern)? {
            let n = match self.host_index.get(&name) {
                Some(n) => *n,
                None => {
                    if self.hosts.len() >= MAX_HOSTS {
                        return Err(Error::TooLarge("слишком много хостов".into()));
                    }
                    self.host_index.insert(name.clone(), self.hosts.len());
                    self.hosts.push((name, Vars::new()));
                    self.hosts.len() - 1
                }
            };
            self.hosts[n].1.extend(vars.clone());
            let g = &mut self.groups[group];
            if g.hosts.last() != Some(&n) {
                g.hosts.push(n);
            }
        }
        Ok(())
    }

    /// Родители раньше потомков; циклы разрываются.
    fn order(&self) -> Vec<usize> {
        let mut state = vec![0u8; self.groups.len()];
        let mut out = vec![];
        for start in 0..self.groups.len() {
            let mut stack = vec![(start, false)];
            while let Some((g, done)) = stack.pop() {
                if done {
                    out.push(g);
                } else if state[g] == 0 {
                    state[g] = 1;
                    stack.push((g, true));
                    stack.extend(self.groups[g].children.iter().filter(|c| state[**c] == 0).map(|c| (*c, false)));
                }
            }
        }
        out.reverse();
        out
    }
}

pub fn parse(input: &Input) -> Result<Parsed> {
    if input.bytes.len() > MAX_BYTES {
        return Err(Error::TooLarge("инвентарь Ansible".into()));
    }
    let text = common::text(input.bytes)?;
    let name = input.file_name.to_lowercase();
    let inv = if name.ends_with(".ini") || (!name.ends_with(".yml") && !name.ends_with(".yaml") && looks_ini(&text)) {
        ini(&text)?
    } else {
        from_yaml(&yaml::parse(&text)?)?
    };
    let items = convert(&inv)?;
    let plaintext = has_plain_secrets(&items);
    Ok(Parsed { plaintext, ..parsed(Source::Ansible, items) })
}

/// Первая значащая строка YAML-инвентаря заканчивается двоеточием или это `---`.
pub fn looks_ini(text: &str) -> bool {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with(['#', ';']));
    lines.next().is_some_and(|l| l != "---" && !l.ends_with(':') && !l.starts_with('{'))
}

/// `web[01:10:2].example.com`, `db-[a:f]`. Несколько диапазонов перемножаются.
fn expand(pattern: &str) -> Result<Vec<String>> {
    let mut done = vec![String::new()];
    let mut rest = pattern;
    while let Some((before, tail)) = rest.split_once('[') {
        let range = tail.split_once(']').and_then(|(r, after)| Some((range(r)?, after)));
        let (values, after): (Vec<String>, &str) = match range {
            Some((v, after)) => (v.into_iter().map(|v| format!("{before}{v}")).collect(), after),
            // Не диапазон, например адрес IPv6 в скобках.
            None => (vec![format!("{before}[")], tail),
        };
        if done.len() * values.len() > MAX_HOSTS {
            return Err(Error::TooLarge("слишком большой диапазон хостов".into()));
        }
        done = done.iter().flat_map(|d| values.iter().map(move |v| format!("{d}{v}"))).collect();
        rest = after;
    }
    done.iter_mut().for_each(|d| d.push_str(rest));
    Ok(done)
}

fn range(r: &str) -> Option<Vec<String>> {
    let parts: Vec<&str> = r.split(':').collect();
    let (from, to, step) = match parts.as_slice() {
        [a, b] => (*a, *b, 1),
        [a, b, s] => (*a, *b, s.parse::<usize>().ok().filter(|s| *s > 0)?),
        _ => return None,
    };
    let digits = |s: &str| !s.is_empty() && s.len() <= 9 && s.bytes().all(|b| b.is_ascii_digit());
    if (digits(from) || from.is_empty()) && digits(to) {
        let width = if from.starts_with('0') && from.len() > 1 { from.len() } else { 0 };
        let (a, b): (u32, u32) = (if from.is_empty() { 0 } else { from.parse().ok()? }, to.parse().ok()?);
        // На один больше предела: превышение заметит вызывающий.
        return (a <= b).then(|| (a..=b).step_by(step).take(MAX_HOSTS + 1).map(|n| format!("{n:0width$}")).collect());
    }
    let letter = |s: &str| s.len() == 1 && s.bytes().all(|b| b.is_ascii_alphabetic());
    if letter(from) && letter(to) && from <= to {
        let (a, b) = (from.as_bytes()[0], to.as_bytes()[0]);
        return Some((a..=b).step_by(step).map(|c| char::from(c).to_string()).collect());
    }
    None
}

/// Слова строки хоста: кавычки и комментарии как в shlex.
fn words(line: &str) -> Option<Vec<String>> {
    let mut out = vec![];
    let mut word: Option<String> = None;
    let mut quote = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (c, quote) {
            (c, Some(q)) if c == q => quote = None,
            ('\\', None | Some('"')) => word.get_or_insert_default().extend(chars.next()),
            (c, Some(_)) => word.get_or_insert_default().push(c),
            ('"' | '\'', None) => {
                quote = Some(c);
                word.get_or_insert_default();
            }
            ('#', None) => break,
            (c, None) if c.is_whitespace() => out.extend(word.take()),
            (c, None) => word.get_or_insert_default().push(c),
        }
    }
    out.extend(word);
    quote.is_none().then_some(out)
}

fn ini(text: &str) -> Result<Inventory> {
    #[derive(Clone, Copy)]
    enum Section {
        Hosts(usize),
        Vars(usize),
        Children(usize),
        Skip,
    }
    let mut inv = Inventory::default();
    let mut section = Section::Hosts(inv.group("ungrouped")?);
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if inv.errors.len() > 1000 {
            return Err(format("это не инвентарь Ansible"));
        }
        let mut fail = |e: &'static str| inv.errors.push((format!("Строка {}", n + 1), e));
        if let Some(head) = line.strip_prefix('[') {
            // Строка `[::1]:22` в скобках — хост, а не секция; секция занимает строку целиком.
            let head = head.split('#').next().unwrap_or("").trim_end();
            if let Some(name) = head.strip_suffix(']') {
                section = match name.trim().rsplit_once(':') {
                    Some((g, "vars")) => Section::Vars(inv.group(g)?),
                    Some((g, "children")) => Section::Children(inv.group(g)?),
                    Some((_, "hosts")) | None => {
                        let name = name.trim().trim_end_matches(":hosts");
                        Section::Hosts(inv.group(name)?)
                    }
                    Some(_) => {
                        fail("неизвестная секция");
                        Section::Skip
                    }
                };
                continue;
            }
        }
        match section {
            Section::Skip => {}
            Section::Children(g) => {
                let child = inv.group(line.split(['#', ' ', '\t']).next().unwrap_or(line))?;
                if child != g {
                    inv.groups[g].children.insert(child);
                }
            }
            Section::Vars(g) => match line.split_once('=') {
                Some((k, v)) => {
                    let v = v.trim();
                    let unquoted = ['"', '\''].iter().find_map(|q| v.strip_prefix(*q)?.strip_suffix(*q)).unwrap_or(v);
                    inv.groups[g].vars.insert(k.trim().to_owned(), Var::Text(unquoted.to_owned()));
                }
                None => fail("ожидалось имя=значение"),
            },
            Section::Hosts(g) => {
                let Some(words) = words(line) else {
                    fail("кавычка не закрыта");
                    continue;
                };
                let Some((host, rest)) = words.split_first() else {
                    continue;
                };
                let mut vars = Vars::new();
                if let Some(bad) = rest.iter().map(|w| w.split_once('=')).find_map(|kv| match kv {
                    Some((k, v)) => {
                        vars.insert(k.to_owned(), Var::Text(v.to_owned()));
                        None
                    }
                    None => Some("ожидалось имя=значение"),
                }) {
                    fail(bad);
                    continue;
                }
                inv.host(host, g, &vars)?;
            }
        }
    }
    Ok(inv)
}

fn vars_of(y: Option<&Yaml>) -> Vars {
    y.map_or(&[][..], Yaml::map)
        .iter()
        .filter_map(|(k, v)| {
            let v = match v {
                Yaml::Text(s) => Var::Text(s.clone()),
                Yaml::Vault => Var::Vault,
                // Списки и словари серверу не нужны.
                _ => return None,
            };
            Some((k.clone(), v))
        })
        .collect()
}

fn from_yaml(doc: &Yaml) -> Result<Inventory> {
    if doc.map().is_empty() {
        return Err(format("это не инвентарь Ansible"));
    }
    let mut inv = Inventory::default();
    let mut queue: Vec<(&str, &Yaml, Option<usize>)> = doc.map().iter().map(|(n, g)| (n.as_str(), g, None)).collect();
    queue.reverse();
    while let Some((name, body, parent)) = queue.pop() {
        let known = body.map().iter().all(|(k, _)| matches!(k.as_str(), "hosts" | "vars" | "children"));
        if !known || !matches!(body, Yaml::Map(_) | Yaml::Null) {
            inv.errors.push((format!("Группа {}", comment(name)), "неизвестная структура группы"));
            if parent.is_none() && inv.errors.len() > 100 {
                return Err(format("это не инвентарь Ansible"));
            }
            continue;
        }
        let g = inv.group(name)?;
        if let Some(p) = parent.filter(|p| *p != g) {
            inv.groups[p].children.insert(g);
        }
        inv.groups[g].vars.extend(vars_of(body.get("vars")));
        match body.get("hosts") {
            Some(Yaml::Text(h)) => inv.host(h, g, &Vars::new())?,
            Some(Yaml::List(l)) => {
                for h in l {
                    if let Yaml::Text(h) = h {
                        inv.host(h, g, &Vars::new())?;
                    }
                }
            }
            Some(h) => {
                for (h, v) in h.map() {
                    inv.host(h, g, &vars_of(Some(v)))?;
                }
            }
            None => {}
        }
        queue.extend(body.get("children").map_or(&[][..], Yaml::map).iter().rev().map(|(n, c)| (n.as_str(), c, Some(g))));
    }
    Ok(inv)
}

/// Похоже на имя переменной с секретом.
fn secret_name(n: &str) -> bool {
    let n = n.to_lowercase();
    ["pass", "secret", "token", "api_key", "apikey", "private_key", "credential"].iter().any(|s| n.contains(s))
        && !n.ends_with("_file")
}

fn convert(inv: &Inventory) -> Result<Vec<crate::ImportItem>> {
    // Группы каждого хоста вместе с предками; порядок «родители раньше» задаёт и приоритет переменных.
    let order = inv.order();
    let mut member: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); inv.hosts.len()];
    let mut total = 0;
    let mut own: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); inv.groups.len()];
    for &g in order.iter().rev() {
        let mut hosts: BTreeSet<usize> = inv.groups[g].hosts.iter().copied().collect();
        for c in &inv.groups[g].children {
            hosts.extend(&own[*c]);
        }
        total += hosts.len() * (1 + inv.groups[g].vars.len());
        if total > MAX_VALUES {
            return Err(Error::TooLarge("слишком большой инвентарь".into()));
        }
        for h in &hosts {
            member[*h].insert(g);
        }
        own[g] = hosts;
    }
    drop(own);
    let all = inv.group_index.get("all");
    let mut items = vec![];
    let mut by_alias: HashMap<String, usize> = HashMap::new();
    let mut jumps = vec![];
    for (n, (name, host_vars)) in inv.hosts.iter().enumerate() {
        let mut vars: BTreeMap<&str, &Var> = BTreeMap::new();
        let groups = order.iter().filter(|g| member[n].contains(g));
        // Переменные `all` самые слабые, даже если группа в нём не перечислена.
        for g in all.into_iter().chain(groups.clone().filter(|g| Some(*g) != all)) {
            vars.extend(inv.groups[*g].vars.iter().map(|(k, v)| (k.as_str(), v)));
        }
        vars.extend(host_vars.iter().map(|(k, v)| (k.as_str(), v)));

        let mut i = item(Kind::Server);
        let mut take = |names: &[&'static str]| -> Option<String> {
            let mut found = None;
            for n in names {
                if let Some(Var::Text(v)) = vars.get(n) {
                    vars.remove(n);
                    found = found.or(common::some(v));
                }
            }
            found
        };
        // Адрес вида host:port в имени допустим, если переменные не говорят другого.
        let parsed_name = common::parse_address(name).filter(|a| a.user.is_none());
        let title = parsed_name.as_ref().map_or(name.clone(), |a| a.host.clone());
        let host = take(&["ansible_host", "ansible_ssh_host"]).unwrap_or_else(|| title.clone());
        let port = take(&["ansible_port", "ansible_ssh_port"])
            .or_else(|| parsed_name.as_ref()?.port.map(|p| p.to_string()))
            .filter(|p| p != "22");
        i.patch.title = Some(title.clone());
        i.attr("host", &host);
        i.attr("port", port.as_deref().unwrap_or(""));
        i.patch.username = take(&["ansible_user", "ansible_ssh_user"]);
        let password = take(&["ansible_password", "ansible_ssh_pass"]);
        let become_password = take(&["ansible_become_password", "ansible_become_pass", "ansible_sudo_pass"]);
        let key = take(&["ansible_ssh_private_key_file", "ansible_private_key_file"]);
        let args = take(&["ansible_ssh_common_args"]);
        i.secret(PASSWORD, password.as_deref().unwrap_or(""));
        i.secret("ansible_become_password", become_password.as_deref().unwrap_or(""));
        if let Some(k) = key {
            i.note(&format!("Ключ: {k}"));
        }
        if let Some(a) = args {
            match proxy_jump(&a) {
                Some(j) => jumps.push((n, j)),
                None => i.note(&format!("ansible_ssh_common_args: {a}")),
            }
        }
        let vault: Vec<&str> = vars.iter().filter(|(_, v)| matches!(v, Var::Vault)).map(|(k, _)| *k).collect();
        if !vault.is_empty() {
            i.note(&format!("Зашифровано ansible-vault, не импортировано: {}", vault.join(", ")));
        }
        for (k, v) in vars {
            match v {
                Var::Text(v) if secret_name(k) => i.secret(k, v),
                Var::Text(v) => i.attr(&format!("var.{k}"), v),
                Var::Vault => {}
            }
        }
        let names: Vec<&str> = groups.map(|g| inv.names[*g].as_str()).filter(|g| !matches!(*g, "all" | "ungrouped")).collect();
        i.attr("ansible_groups", &names.join(","));
        by_alias.entry(name.to_lowercase()).or_insert(n);
        by_alias.entry(title.to_lowercase()).or_insert(n);
        by_alias.entry(host.to_lowercase()).or_insert(n);
        items.push(i);
    }
    for (n, spec) in jumps {
        if !link_jump(n, &spec, &mut items, &mut by_alias) {
            items[n].error = Some("недопустимый адрес ProxyJump".into());
        }
    }
    items.extend(inv.errors.iter().map(|(t, e)| error_item(Kind::Server, t.as_str(), *e)));
    Ok(items)
}

/// `-J bastion` или `-o ProxyJump=bastion`, если других параметров нет.
fn proxy_jump(args: &str) -> Option<String> {
    let w = words(args)?;
    let w: Vec<&str> = w.iter().map(String::as_str).collect();
    let target = match w.as_slice() {
        ["-J", j] => j,
        ["-o", o] => o.strip_prefix("ProxyJump=")?,
        [o] => o.strip_prefix("-oProxyJump=").or_else(|| o.strip_prefix("-J"))?,
        _ => return None,
    };
    common::some(target)
}

/// Имя группы Ansible: латиница, цифры и подчёркивание.
fn group_name(s: &str) -> Option<String> {
    let name: String = s.trim().chars().map(|c| if c.is_alphanumeric() { c } else { '_' }).collect();
    let name = if name.starts_with(|c: char| c.is_numeric()) { format!("_{name}") } else { name };
    (name.chars().any(char::is_alphanumeric) && !matches!(name.as_str(), "all" | "ungrouped")).then_some(name)
}

/// Строка JSON в двойных кавычках — корректный скаляр YAML.
fn quoted(s: &str) -> String {
    serde_json::Value::from(s).to_string()
}

/// YAML-инвентарь. Секретов нет, ключи отдаёт агент. Группы: `ansible_groups`, теги и окружение.
pub fn export(views: &[EntryView], all: &[EntryView]) -> Result<Zeroizing<Vec<u8>>> {
    let servers: Vec<&EntryView> = views.iter().filter(|e| e.kind == Kind::Server).collect();
    if servers.is_empty() {
        return Err(Error::Invalid("среди выбранных записей нет серверов".into()));
    }
    // `{{` попало бы в шаблоны Jinja, но такие символы не проходят is_safe_ssh_word.
    let names = aliases(&servers);
    let mut out = String::from("# Создано Arsenal\nall:\n  hosts:\n");
    let mut groups: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    let mut written = 0;
    for e in &servers {
        let alias = &names[&e.id];
        let Some(a) = address(e) else {
            out.push_str(&format!("    # Пропущено, недопустимый адрес или пользователь: {}\n", comment(&e.title)));
            continue;
        };
        written += 1;
        out.push_str(&format!("    {}:\n      ansible_host: {}\n", quoted(alias), quoted(&a.host)));
        if let Some(p) = a.port {
            out.push_str(&format!("      ansible_port: {p}\n"));
        }
        if let Some(u) = &a.user {
            out.push_str(&format!("      ansible_user: {}\n", quoted(u)));
        }
        if let Some(id) = e.attrs.get("jump").and_then(|j| Uuid::parse_str(j).ok()).filter(|id| *id != e.id) {
            match all.iter().find(|x| x.id == id).and_then(|x| hop(&address(x)?)) {
                Some(h) => out.push_str(&format!("      ansible_ssh_common_args: {}\n", quoted(&format!("-o ProxyJump={h}")))),
                None => out.push_str("      # Промежуточный сервер удалён или имеет недопустимый адрес\n"),
            }
        }
        let listed = e.attrs.get("ansible_groups").map_or("", String::as_str).split(',');
        let env = e.attrs.get("env").map(String::as_str);
        for g in listed.chain(e.tags.iter().map(String::as_str)).chain(env).filter_map(group_name) {
            let hosts = groups.entry(g).or_default();
            if hosts.last() != Some(&alias.as_str()) {
                hosts.push(alias);
            }
        }
    }
    if written == 0 {
        return Err(Error::Invalid("у выбранных серверов нет допустимого адреса".into()));
    }
    if !groups.is_empty() {
        out.push_str("  children:\n");
        for (g, hosts) in &groups {
            out.push_str(&format!("    {}:\n      hosts:\n", quoted(g)));
            for h in hosts {
                out.push_str(&format!("        {}:\n", quoted(h)));
            }
        }
    }
    Ok(Zeroizing::new(out.into_bytes()))
}
