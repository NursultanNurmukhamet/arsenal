//! Динамический инвентарь Ansible. Секретов в нём нет: ключи подаёт ssh-agent.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use arsenal_core::{
    model::{EntryView, Kind},
    vault::Vault,
};
use serde_json::{Value, json};

use crate::{error::Result, ssh};

fn clean(s: &str, extra: &str) -> String {
    s.trim().chars().map(|c| if c.is_alphanumeric() || c == '_' || extra.contains(c) { c } else { '_' }).collect()
}

fn group_name(s: &str) -> String {
    let n = clean(s, "");
    if n.starts_with(|c: char| c.is_numeric()) { format!("_{n}") } else { n }
}

pub fn build(vault: &Vault, only: Option<&str>) -> Result<Value> {
    let groups: HashMap<_, _> = vault.groups().into_iter().map(|g| (g.id, g)).collect();
    let servers: Vec<EntryView> =
        vault.entries().into_iter().filter(|e| e.kind == Kind::Server && !e.trashed && e.attrs.contains_key("host")).collect();
    let mut hostvars = BTreeMap::new();
    let mut members: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for e in &servers {
        let mut names: BTreeSet<String> = e.tags.iter().map(|t| group_name(t)).collect();
        names.extend(e.attrs.get("env").map(|v| group_name(v)));
        names.extend(e.attrs.get("ansible_groups").into_iter().flat_map(|v| v.split(',')).map(group_name));
        if let Some(g) = groups.get(&e.group).filter(|g| g.parent.is_some()) {
            names.insert(group_name(&g.name));
        }
        names.retain(|n| !n.is_empty() && n != "all" && n != "ungrouped" && n != "_meta");
        if only.is_some_and(|g| !names.contains(&group_name(g))) {
            continue;
        }
        let t = ssh::target(vault, e.id)?;
        let base = clean(&e.title, ".-");
        let mut alias = base.clone();
        let mut n = 2;
        while hostvars.contains_key(&alias) || alias.is_empty() {
            alias = format!("{base}_{n}");
            n += 1;
        }
        let mut vars = json!({ "ansible_host": t.host, "ansible_port": t.port, "arsenal_id": e.id, "arsenal_title": e.title });
        if !t.user.is_empty() {
            vars["ansible_user"] = json!(t.user);
        }
        if !t.jumps.is_empty() {
            vars["ansible_ssh_common_args"] = json!(format!("-o ProxyJump={}", t.jumps.join(",")));
        }
        for (k, v) in [("env", "arsenal_env"), ("os", "arsenal_os"), ("provider", "arsenal_provider")] {
            if let Some(x) = e.attrs.get(k) {
                vars[v] = json!(x);
            }
        }
        for g in names {
            members.entry(g).or_default().insert(alias.clone());
        }
        hostvars.insert(alias, vars);
    }
    let mut out = json!({ "_meta": { "hostvars": hostvars }, "all": { "hosts": hostvars.keys().collect::<Vec<_>>(),
        "children": members.keys().collect::<Vec<_>>() } });
    for (g, hosts) in members {
        out[g] = json!({ "hosts": hosts });
    }
    Ok(out)
}

/// Тот же инвентарь в виде YAML для предпросмотра. Строки JSON допустимы в YAML как есть.
pub fn to_yaml(inv: &Value) -> String {
    let mut out = String::from("all:\n  hosts:\n");
    for (host, vars) in inv["_meta"]["hostvars"].as_object().into_iter().flatten() {
        out += &format!("    {}:\n", json!(host));
        for (k, v) in vars.as_object().into_iter().flatten() {
            out += &format!("      {k}: {v}\n");
        }
    }
    out += "  children:\n";
    for (g, body) in inv.as_object().into_iter().flatten().filter(|(g, _)| *g != "_meta" && *g != "all") {
        out += &format!("    {}:\n      hosts:\n", json!(g));
        for h in body["hosts"].as_array().into_iter().flatten() {
            out += &format!("        {h}:\n");
        }
    }
    out
}
