//! `arsenal browser install`: регистрирует посредника native messaging для Chrome, Edge, Brave,
//! Chromium и Firefox текущего пользователя. Права администратора не нужны: всё пишется в профиль.

use std::path::{Path, PathBuf};

use serde_json::json;

/// Имя посредника. Расширение обращается к нему через `chrome.runtime.connectNative`.
pub const HOST: &str = "com.arsenal.browser";
/// ID расширения из Chrome Web Store или распакованного, с ключом из manifest.json.
pub const EXTENSION_ID: &str = "abopaideojignffgpiheeddonppkfcmk";
/// ID расширения в Firefox (`browser_specific_settings.gecko.id`).
pub const FIREFOX_ID: &str = "browser@arsenal.app";

/// Путь к посреднику: рядом с самой командой `arsenal`.
pub fn host_binary() -> std::io::Result<PathBuf> {
    let name = if cfg!(windows) { "arsenal-browser-host.exe" } else { "arsenal-browser-host" };
    let path = std::env::current_exe()?.with_file_name(name);
    if path.is_file() {
        return Ok(path);
    }
    // Tauri кладёт внешние программы с суффиксом платформы, если их не переименовали.
    let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
    std::fs::read_dir(&dir)?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("arsenal-browser-host")))
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, format!("нет {name} рядом с arsenal")))
}

pub fn chrome_manifest(host: &Path, ids: &[String]) -> String {
    let origins: Vec<String> = ids.iter().map(|id| format!("chrome-extension://{id}/")).collect();
    let v = json!({ "name": HOST, "description": "Arsenal", "path": host, "type": "stdio", "allowed_origins": origins });
    serde_json::to_string_pretty(&v).unwrap_or_default()
}

pub fn firefox_manifest(host: &Path) -> String {
    let v = json!({ "name": HOST, "description": "Arsenal", "path": host, "type": "stdio", "allowed_extensions": [FIREFOX_ID] });
    serde_json::to_string_pretty(&v).unwrap_or_default()
}

/// Куда браузеры смотрят за манифестами на Linux и macOS.
#[cfg(not(windows))]
fn manifest_dirs(home: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let chrome: &[&str] = if cfg!(target_os = "macos") {
        &[
            "Library/Application Support/Google/Chrome",
            "Library/Application Support/Chromium",
            "Library/Application Support/Microsoft Edge",
            "Library/Application Support/BraveSoftware/Brave-Browser",
            "Library/Application Support/Vivaldi",
        ]
    } else {
        &[
            ".config/google-chrome",
            ".config/chromium",
            ".config/microsoft-edge",
            ".config/BraveSoftware/Brave-Browser",
            ".config/vivaldi",
        ]
    };
    let firefox = if cfg!(target_os = "macos") {
        "Library/Application Support/Mozilla/NativeMessagingHosts"
    } else {
        ".mozilla/native-messaging-hosts"
    };
    (chrome.iter().map(|d| home.join(d).join("NativeMessagingHosts")).collect(), vec![home.join(firefox)])
}

/// Ключи реестра Windows, где браузеры ищут путь к манифесту.
#[cfg(windows)]
const REGISTRY: &[(&str, bool)] = &[
    (r"HKCU\Software\Google\Chrome\NativeMessagingHosts", false),
    (r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts", false),
    (r"HKCU\Software\Chromium\NativeMessagingHosts", false),
    (r"HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts", false),
    (r"HKCU\Software\Mozilla\NativeMessagingHosts", true),
];

/// Регистрирует посредника. Возвращает, куда записано, для вывода пользователю.
pub fn install(extra_ids: &[String]) -> std::io::Result<Vec<String>> {
    let host = host_binary()?;
    let mut ids = vec![EXTENSION_ID.to_owned()];
    for id in extra_ids {
        if id.len() != 32 || !id.chars().all(|c| ('a'..='p').contains(&c)) {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("неверный ID расширения: {id}")));
        }
        ids.push(id.clone());
    }
    let chrome = chrome_manifest(&host, &ids);
    let firefox = firefox_manifest(&host);
    let mut done = Vec::new();

    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).ok_or(std::io::ErrorKind::NotFound)?;
        let dir = base.join("Arsenal").join("browser");
        std::fs::create_dir_all(&dir)?;
        let (chrome_path, firefox_path) = (dir.join(format!("{HOST}.json")), dir.join(format!("{HOST}.firefox.json")));
        std::fs::write(&chrome_path, chrome)?;
        std::fs::write(&firefox_path, firefox)?;
        for (key, is_firefox) in REGISTRY {
            let target = if *is_firefox { &firefox_path } else { &chrome_path };
            let full = format!(r"{key}\{HOST}");
            let ok = std::process::Command::new("reg")
                .args(["add", &full, "/ve", "/t", "REG_SZ", "/d"])
                .arg(target)
                .arg("/f")
                .output()
                .is_ok_and(|o| o.status.success());
            if ok {
                done.push(full);
            }
        }
    }
    #[cfg(not(windows))]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from).ok_or(std::io::ErrorKind::NotFound)?;
        let (chrome_dirs, firefox_dirs) = manifest_dirs(&home);
        for (dirs, text) in [(chrome_dirs, &chrome), (firefox_dirs, &firefox)] {
            for dir in dirs {
                // Каталог браузера есть, только если браузер установлен; лишних папок не создаём.
                if !dir.parent().is_some_and(Path::exists) {
                    continue;
                }
                std::fs::create_dir_all(&dir)?;
                let path = dir.join(format!("{HOST}.json"));
                std::fs::write(&path, text)?;
                done.push(path.display().to_string());
            }
        }
    }
    Ok(done)
}

/// Убирает регистрацию. Расширение после этого не достучится до Arsenal.
pub fn uninstall() -> std::io::Result<Vec<String>> {
    let mut done = Vec::new();
    #[cfg(windows)]
    {
        for (key, _) in REGISTRY {
            let full = format!(r"{key}\{HOST}");
            let ok = std::process::Command::new("reg").args(["delete", &full, "/f"]).output().is_ok_and(|o| o.status.success());
            if ok {
                done.push(full);
            }
        }
        if let Some(base) = std::env::var_os("LOCALAPPDATA") {
            let _ = std::fs::remove_dir_all(PathBuf::from(base).join("Arsenal").join("browser"));
        }
    }
    #[cfg(not(windows))]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from).ok_or(std::io::ErrorKind::NotFound)?;
        let (chrome_dirs, firefox_dirs) = manifest_dirs(&home);
        for dir in chrome_dirs.into_iter().chain(firefox_dirs) {
            let path = dir.join(format!("{HOST}.json"));
            if std::fs::remove_file(&path).is_ok() {
                done.push(path.display().to_string());
            }
        }
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifests_are_locked_to_our_extension() {
        let host = Path::new("/opt/Arsenal/arsenal-browser-host");
        let chrome: serde_json::Value = serde_json::from_str(&chrome_manifest(host, &[EXTENSION_ID.into()])).unwrap();
        assert_eq!(chrome["name"], HOST);
        assert_eq!(chrome["type"], "stdio");
        assert_eq!(chrome["allowed_origins"], json!([format!("chrome-extension://{EXTENSION_ID}/")]));
        let firefox: serde_json::Value = serde_json::from_str(&firefox_manifest(host)).unwrap();
        assert_eq!(firefox["allowed_extensions"], json!([FIREFOX_ID]));
    }
}
