//! Переменные CI/CD GitLab: ответ API `GET /projects/:id/variables` или `/groups/:id/variables`.
//!
//! Каждая среда (`environment_scope`) становится одной записью «Переменные окружения». Значения идут
//! только в секретные поля; в тексты ошибок и заметок попадают одни имена.

use std::collections::BTreeMap;

use arsenal_core::model::{ENV_PREFIX, Kind};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::{
    ImportItem, Input, Parsed, Source,
    common::{error_item, is_env_name, item, parsed},
    error::{Error, Result},
};

const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_VARIABLES: usize = 10_000;
const ALL: &str = "*";

#[derive(Deserialize)]
struct Variable {
    key: String,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    variable_type: Option<String>,
    #[serde(default)]
    environment_scope: Option<String>,
    #[serde(default)]
    hidden: bool,
}

impl Drop for Variable {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.value.zeroize();
    }
}

/// `file_name` здесь не файл, а название проекта или группы: оно становится названием записи.
pub fn parse(input: &Input) -> Result<Parsed> {
    if input.bytes.len() > MAX_BYTES {
        return Err(Error::TooLarge("список переменных GitLab".into()));
    }
    // Текст ошибки serde мог бы содержать кусок значения, поэтому он не показывается.
    let list: Vec<Variable> =
        serde_json::from_slice(input.bytes).map_err(|_| Error::Format("это не список переменных GitLab".into()))?;
    if list.len() > MAX_VARIABLES {
        return Err(Error::TooLarge("список переменных GitLab".into()));
    }
    let name = match input.file_name.trim().trim_end_matches(".json") {
        "" => "GitLab",
        n => n,
    };
    let mut scopes: BTreeMap<String, (ImportItem, Vec<String>, Vec<String>)> = BTreeMap::new();
    let mut errors = vec![];
    for v in &list {
        if !is_env_name(&v.key) || v.key.len() > 255 {
            let shown: String = v.key.chars().filter(|c| !c.is_control()).take(60).collect();
            errors.push(error_item(Kind::Env, shown, "недопустимое имя переменной"));
            continue;
        }
        let scope = v.environment_scope.as_deref().filter(|s| !s.is_empty()).unwrap_or(ALL);
        let (main, empty, files) = scopes.entry(scope.to_owned()).or_insert_with(|| {
            let mut main = item(Kind::Env);
            main.patch.title = Some(if scope == ALL { name.to_owned() } else { format!("{name} ({scope})") });
            main.patch.tags = Some(vec!["gitlab".into()]);
            (main, vec![], vec![])
        });
        match v.value.as_deref().filter(|x| !x.is_empty()) {
            // Скрытые переменные GitLab по API не отдаёт.
            None => empty.push(if v.hidden { format!("{} (скрыта в GitLab)", v.key) } else { v.key.clone() }),
            Some(value) => {
                main.patch.secrets.insert(format!("{ENV_PREFIX}{}", v.key), Zeroizing::new(value.to_owned()));
                if v.variable_type.as_deref() == Some("file") {
                    files.push(v.key.clone());
                }
            }
        }
    }
    let mut items = vec![];
    let mut plaintext = false;
    for (_, (mut main, empty, files)) in scopes {
        if !files.is_empty() {
            main.note(&format!("Переменные-файлы (значение — содержимое файла): {}", files.join(", ")));
        }
        if !empty.is_empty() && !main.patch.secrets.is_empty() {
            main.note(&format!("Переменные без значения: {}", empty.join(", ")));
        }
        // Среда, где нет ни одного значения, записью не становится.
        if main.patch.secrets.is_empty() {
            let title = main.patch.title.take().unwrap_or_default();
            errors.push(error_item(Kind::Env, title, format!("нет значений для переноса: {}", empty.join(", "))));
            continue;
        }
        plaintext = true;
        items.push(main);
    }
    items.append(&mut errors);
    Ok(Parsed { plaintext, ..parsed(Source::Gitlab, items) })
}
