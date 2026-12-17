//! Запуск ssh в терминале пользователя (3.3.3).

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use crate::{Result, text};

/// Терминалы системы в порядке предпочтения: идентификатор, название, программа.
#[cfg(windows)]
const KNOWN: &[(&str, &str, &str)] = &[
    ("wt", "Windows Terminal", "wt.exe"),
    ("powershell", "PowerShell", "powershell.exe"),
    ("cmd", "Командная строка", "cmd.exe"),
];
#[cfg(target_os = "macos")]
const KNOWN: &[(&str, &str, &str)] =
    &[("terminal", "Terminal", "/usr/bin/osascript"), ("iterm", "iTerm2", "/Applications/iTerm.app")];
#[cfg(all(unix, not(target_os = "macos")))]
const KNOWN: &[(&str, &str, &str)] = &[
    ("gnome-terminal", "GNOME Terminal", "gnome-terminal"),
    ("ptyxis", "Ptyxis", "ptyxis"),
    ("konsole", "Konsole", "konsole"),
    ("xfce4-terminal", "Xfce Terminal", "xfce4-terminal"),
    ("kitty", "kitty", "kitty"),
    ("alacritty", "Alacritty", "alacritty"),
    ("wezterm", "WezTerm", "wezterm"),
    ("foot", "foot", "foot"),
    ("xterm", "xterm", "xterm"),
    ("x-terminal-emulator", "Терминал по умолчанию", "x-terminal-emulator"),
];

fn find(program: &str) -> Option<PathBuf> {
    let p = Path::new(program);
    if p.is_absolute() {
        return p.exists().then(|| p.into());
    }
    let path = std::env::var_os("PATH")?;
    // symlink_metadata: псевдонимы приложений Microsoft Store не открываются как обычные файлы.
    std::env::split_paths(&path).filter(|d| d.is_absolute()).map(|d| d.join(program)).find(|p| p.symlink_metadata().is_ok())
}

pub fn available() -> Vec<(&'static str, &'static str)> {
    KNOWN.iter().filter(|(_, _, p)| find(p).is_some()).map(|(id, name, _)| (*id, *name)).collect()
}

pub fn open(terminal: &str, program: &Path, args: &[String], env: &[(String, String)]) -> Result<()> {
    let pick = |id: &str| KNOWN.iter().find(|k| k.0 == id).and_then(|k| Some((k.0, find(k.2)?)));
    let chosen = if terminal == "auto" { None } else { pick(terminal) };
    let (id, path) = chosen.or_else(|| KNOWN.iter().find_map(|k| pick(k.0))).ok_or("не найдена программа терминала")?;
    let mut cmd = Command::new(path);
    cmd.envs(env.iter().map(|(k, v)| (k, v)));
    if let Some(home) = std::env::home_dir() {
        cmd.current_dir(home);
    }
    prepare(&mut cmd, id, program, args)?;
    let mut child = cmd.spawn().map_err(|e| format!("терминал не запустился: {e}"))?;
    // Завершившийся процесс нужно дождаться, иначе в Unix он останется зомби.
    std::thread::spawn(move || drop(child.wait()));
    Ok(())
}

#[cfg(windows)]
fn prepare(cmd: &mut Command, id: &str, program: &Path, args: &[String]) -> Result<()> {
    use std::os::windows::process::CommandExt;
    const NEW_CONSOLE: u32 = 0x10;
    let program = program.to_string_lossy().into_owned();
    match id {
        // Точка с запятой разделяет команды самого wt.
        "wt" if args.iter().any(|a| a.contains(';')) => return Err("адрес содержит недопустимые символы".into()),
        "wt" => {
            cmd.args(["new-tab", &program]).args(args);
        }
        "powershell" => {
            let line: Vec<String> = std::iter::once(&program).chain(args).map(|a| quote_powershell(a)).collect();
            cmd.args(["-NoLogo", "-NoExit", "-Command", &format!("& {}", line.join(" "))]).creation_flags(NEW_CONSOLE);
        }
        _ => {
            // cmd.exe не имеет надёжного экранирования, поэтому разрешены только безопасные символы.
            if std::iter::once(&program).chain(args).any(|a| !plain_for_cmd(a)) {
                return Err("адрес содержит символы, небезопасные для cmd; выберите другой терминал".into());
            }
            cmd.raw_arg(format!("/k {program} {}", args.join(" "))).creation_flags(NEW_CONSOLE);
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn prepare(cmd: &mut Command, id: &str, program: &Path, args: &[String]) -> Result<()> {
    let program = program.to_string_lossy().into_owned();
    let line = std::iter::once(&program).chain(args).map(|a| quote_sh(a)).collect::<Vec<_>>().join(" ");
    let script = match id {
        "iterm" => "tell application \"iTerm\"\nactivate\ncreate window with default profile command (item 1 of argv)\nend tell",
        _ => "tell application \"Terminal\"\nactivate\ndo script (item 1 of argv)\nend tell",
    };
    if id == "iterm" {
        *cmd = Command::new("/usr/bin/osascript");
    }
    // Команда передаётся аргументом и не подставляется в текст AppleScript.
    cmd.args(["-e", &format!("on run argv\n{script}\nend run"), &line]);
    Ok(())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn prepare(cmd: &mut Command, id: &str, program: &Path, args: &[String]) -> Result<()> {
    match id {
        "gnome-terminal" | "ptyxis" => cmd.arg("--"),
        "xfce4-terminal" => cmd.arg("-x"),
        "wezterm" => cmd.args(["start", "--"]),
        "kitty" | "foot" => cmd,
        _ => cmd.arg("-e"),
    };
    cmd.arg(program).args(args);
    Ok(())
}

#[cfg_attr(not(windows), allow(dead_code))]
fn quote_powershell(s: &str) -> String {
    // PowerShell считает кавычками и типографские варианты апострофа.
    let quotes = ['\'', '\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}'];
    let body: String = s.chars().flat_map(|c| std::iter::repeat_n(c, if quotes.contains(&c) { 2 } else { 1 })).collect();
    format!("'{body}'")
}

#[cfg_attr(not(windows), allow(dead_code))]
fn plain_for_cmd(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_alphanumeric() || "._-@:[]\\/=".contains(c))
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn quote_sh(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn home() -> Result<PathBuf> {
    std::env::home_dir().ok_or_else(|| text("не найдена домашняя папка"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(quote_powershell("a'b\u{2019}c"), "'a''b\u{2019}\u{2019}c'");
        assert_eq!(quote_sh("a'b"), "'a'\\''b'");
        assert!(plain_for_cmd(r"IdentityAgent=\\.\pipe\arsenal-1") && plain_for_cmd("root@[::1]:22"));
        for bad in ["a&b", "a b", "%PATH%", "a^b", "a|b", "a\"b", ""] {
            assert!(!plain_for_cmd(bad), "{bad}");
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn passes_arguments_untouched() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let (fake, out) = (dir.path().join("show"), dir.path().join("out"));
        std::fs::write(&fake, format!("#!/bin/sh\nprintf '%s|' \"$@\" > {}\n", out.display())).unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut cmd = Command::new("/usr/bin/env");
        prepare(&mut cmd, "kitty", &fake, &["-p".into(), "22".into(), "a b;$(id)".into()]).unwrap();
        assert!(cmd.status().unwrap().success());
        assert_eq!(std::fs::read_to_string(out).unwrap(), "-p|22|a b;$(id)|");
    }
}
