//! Связь ядра с системой и окном.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use arsenal_app::{ApiError, App, Host, Result, Terminal, settings::Settings};
use arsenal_platform::{clipboard::Clipboard, quick::QuickUnlock, terminal};
use serde_json::{Value, json};
use tauri::{AppHandle, Emitter, Manager, UserAttentionType};
use tauri_plugin_autostart::ManagerExt;
use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};
use tauri_plugin_notification::NotificationExt;
use zeroize::Zeroizing;

use crate::tray;

const QUICK_SEARCH: &str = "Ctrl+Shift+Space";

pub struct Shell {
    app: AppHandle,
    clipboard: Clipboard,
    quick: QuickUnlock,
    shortcut: Mutex<Option<String>>,
}

fn unsupported(e: String) -> ApiError {
    ApiError::new("unsupported", e)
}

impl Shell {
    pub fn new(app: AppHandle, dir: &Path) -> Self {
        Self { app, clipboard: Clipboard::default(), quick: QuickUnlock::new(dir.join("quick")), shortcut: Mutex::new(None) }
    }

    pub fn clear_clipboard(&self) {
        let _ = self.clipboard.clear();
    }

    /// Применяет настройки, которые зависят от системы. Неудача не мешает работе, но владелец о ней узнаёт.
    pub fn apply(&self, s: &Settings) {
        if let Some(w) = self.app.get_webview_window("main") {
            let _ = w.set_content_protected(s.block_screenshots);
        }
        let autostart = self.app.autolaunch();
        if autostart.is_enabled().unwrap_or(false) != s.autostart {
            let r = if s.autostart { autostart.enable() } else { autostart.disable() };
            if let Err(e) = r {
                self.notify("Arsenal", &format!("Автозапуск не изменён: {e}"));
            }
        }
        let combo = s.hotkeys.get("quick_search").filter(|c| !c.is_empty()).map_or(QUICK_SEARCH, String::as_str).to_owned();
        let combo = if cfg!(target_os = "macos") { combo.replace("Ctrl", "Cmd") } else { combo };
        let mut current = self.shortcut.lock().unwrap_or_else(|e| e.into_inner());
        if current.as_deref() == Some(&combo) {
            return;
        }
        let shortcuts = self.app.global_shortcut();
        if let Some(old) = current.take() {
            let _ = shortcuts.unregister(old.as_str());
        }
        let r = shortcuts.on_shortcut(combo.as_str(), |app, _, e| {
            if e.state() == ShortcutState::Pressed {
                crate::show(app);
                let _ = app.emit("arsenal", json!({ "type": "quick_search" }));
            }
        });
        match r {
            Ok(()) => *current = Some(combo),
            // В Wayland глобальные сочетания недоступны, там назначают команду arsenal --quick-search.
            Err(e) => eprintln!("Глобальное сочетание {combo} не назначено: {e}"),
        }
    }
}

impl Host for Shell {
    fn emit(&self, event: Value) {
        let kind = event["type"].as_str().unwrap_or("").to_owned();
        let _ = self.app.emit("arsenal", event);
        if !matches!(kind.as_str(), "status" | "entries" | "approvals") {
            return;
        }
        // Событие может прийти, пока ядро занято, поэтому обратный вызов идёт отдельной задачей.
        let app = self.app.clone();
        tauri::async_runtime::spawn_blocking(move || {
            let Some(state) = app.try_state::<Arc<App>>() else { return };
            if kind == "approvals" {
                if state.pending_approvals() == 0
                    && let Some(w) = app.get_webview_window("main")
                {
                    let _ = w.set_always_on_top(false);
                }
                return;
            }
            tray::refresh(&app, &state);
        });
    }

    fn notify(&self, title: &str, body: &str) {
        let _ = self.app.notification().builder().title(title).body(body).show();
    }

    /// Окно поднимается без захвата фокуса: случайное нажатие в другой программе не должно одобрить операцию.
    fn attention(&self) {
        if let Some(w) = self.app.get_webview_window("main") {
            let _ = w.unminimize();
            let _ = w.set_always_on_top(true);
            let _ = w.show();
            let _ = w.request_user_attention(Some(UserAttentionType::Critical));
        }
    }

    fn show(&self) {
        crate::show(&self.app);
    }

    fn copy_secret(&self, text: &str, seconds: u32) -> Result<()> {
        self.clipboard.copy(text, seconds).map_err(unsupported)
    }

    fn clear_clipboard(&self) {
        let _ = self.clipboard.clear();
    }

    fn terminals(&self) -> Vec<Terminal> {
        terminal::available().into_iter().map(|(id, name)| Terminal { id: id.into(), name: name.into() }).collect()
    }

    fn open_terminal(&self, terminal: &str, program: &Path, args: &[String], env: &[(String, String)]) -> Result<()> {
        terminal::open(terminal, program, args, env).map_err(unsupported)
    }

    fn quick_unlock_problem(&self) -> Option<String> {
        self.quick.problem()
    }

    fn quick_store(&self, vault: &Path, secret: &[u8]) -> Result<()> {
        self.quick.store(vault, secret).map_err(unsupported)
    }

    fn quick_load(&self, vault: &Path) -> Result<Zeroizing<Vec<u8>>> {
        self.quick.load(vault).map_err(unsupported)
    }

    fn quick_exists(&self, vault: &Path) -> bool {
        self.quick.exists(vault)
    }

    fn quick_delete(&self, vault: &Path) {
        self.quick.delete(vault);
    }

    fn home(&self) -> Result<PathBuf> {
        terminal::home().map_err(unsupported)
    }

    fn settings_changed(&self, s: &Settings) -> Result<()> {
        self.apply(s);
        if let Some(state) = self.app.try_state::<Arc<App>>() {
            tray::refresh(&self.app, &state);
        }
        Ok(())
    }
}
