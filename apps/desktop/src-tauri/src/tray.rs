//! Иконка в трее с последними серверами и аварийным стопом (4.11).

use std::sync::Arc;

use arsenal_app::{App, Caller};
use serde_json::json;
use tauri::{
    AppHandle, Emitter, Manager, Wry,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};

const ID: &str = "main";

/// В Linux иконка видна, только если её кто-то показывает (в GNOME без расширения некому).
pub fn supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        static FOUND: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *FOUND.get_or_init(arsenal_platform::session::tray_available)
    }
    #[cfg(not(target_os = "linux"))]
    true
}

fn menu(app: &AppHandle, english: bool, servers: &[(String, String)], unlocked: bool) -> tauri::Result<Menu<Wry>> {
    let t = |ru: &'static str, en: &'static str| if english { en } else { ru };
    let item = |id: &str, text: &str, on: bool| MenuItem::with_id(app, id, text, on, None::<&str>);
    let line = || PredefinedMenuItem::separator(app);
    let m = Menu::new(app)?;
    m.append(&item("show", t("Открыть Arsenal", "Open Arsenal"), true)?)?;
    m.append(&item("search", t("Быстрый поиск", "Quick search"), unlocked)?)?;
    m.append(&line()?)?;
    for (id, title) in servers {
        // Амперсанд в меню Windows и GTK означает подчёркивание буквы.
        m.append(&item(&format!("server:{id}"), &title.replace('&', "&&"), true)?)?;
    }
    if !servers.is_empty() {
        m.append(&line()?)?;
    }
    m.append(&item("lock", t("Заблокировать", "Lock"), unlocked)?)?;
    m.append(&item("stop", t("Аварийный стоп агентов", "Emergency stop"), true)?)?;
    m.append(&line()?)?;
    m.append(&item("quit", t("Выход", "Quit"), true)?)?;
    Ok(m)
}

pub fn create(app: &AppHandle) -> tauri::Result<()> {
    let state = app.state::<Arc<App>>().inner().clone();
    let english = state.settings().language == "en";
    let mut b = TrayIconBuilder::with_id(ID)
        .tooltip("Arsenal")
        .menu(&menu(app, english, &[], false)?)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, e| run(app, e.id().as_ref()))
        .on_tray_icon_event(|tray, e| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                crate::show(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        b = b.icon(icon.clone());
    }
    b.build(app)?;
    Ok(())
}

pub fn refresh(app: &AppHandle, state: &Arc<App>) {
    let Some(tray) = app.tray_by_id(ID) else { return };
    let servers = state.recent_servers(5);
    let english = state.settings().language == "en";
    if let Ok(m) = menu(app, english, servers.as_deref().unwrap_or_default(), servers.is_some()) {
        let _ = tray.set_menu(Some(m));
    }
}

fn run(app: &AppHandle, id: &str) {
    let state = app.state::<Arc<App>>().inner().clone();
    match id {
        "show" => crate::show(app),
        "search" => {
            crate::show(app);
            let _ = app.emit("arsenal", json!({ "type": "quick_search" }));
        }
        "lock" => state.lock_vault("owner"),
        "stop" => {
            if let Err(e) = state.emergency_stop() {
                eprintln!("Аварийный стоп: {e}");
            }
        }
        "quit" => app.exit(0),
        _ => {
            let Some(id) = id.strip_prefix("server:").map(str::to_owned) else { return };
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                if let Err(e) = state.call(Caller::Ui, "ssh.connect", json!({ "id": id })).await {
                    use tauri_plugin_notification::NotificationExt;
                    let _ = app.notification().builder().title("Arsenal").body(&e.message).show();
                }
            });
        }
    }
}
