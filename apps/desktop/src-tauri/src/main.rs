//! Оболочка Arsenal: окно, трей, уведомления. Вся логика в arsenal-app.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod host;
mod tray;

use std::sync::Arc;

use arsenal_app::{ApiError, App, Caller, service, settings};
use serde_json::Value;
use tauri::{AppHandle, Manager, RunEvent, WindowEvent};
use tauri_plugin_dialog::{DialogExt, MessageDialogKind};

use host::Shell;

#[tauri::command]
async fn api(app: tauri::State<'_, Arc<App>>, method: String, params: Option<Value>) -> Result<Value, ApiError> {
    app.call(Caller::Ui, &method, params.unwrap_or(Value::Null)).await
}

pub(crate) fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn start(app: &AppHandle) -> Result<(), Box<dyn std::error::Error>> {
    let dir = settings::data_dir()?;
    std::fs::create_dir_all(&dir)?;
    let shell = Arc::new(Shell::new(app.clone(), &dir));
    let state = tauri::async_runtime::block_on(async {
        let state = App::start(&dir, shell.clone(), &arsenal_core::agent::Agent::default_endpoint()?)?;
        service::serve(&state, &service::default_endpoint()?)?;
        service::serve_as(&state, &service::browser_endpoint()?, arsenal_app::Caller::Browser)?;
        Ok::<_, Box<dyn std::error::Error>>(state)
    })?;
    app.manage(state.clone());
    app.manage(shell.clone());
    shell.apply(&state.settings());
    tray::create(app)?;

    let weak = Arc::downgrade(&state);
    arsenal_platform::session::watch(move || {
        if let Some(app) = weak.upgrade().filter(|a| a.settings().lock_on_os_lock) {
            app.lock_vault("os_lock");
        }
    });
    let hidden = std::env::args().any(|a| a == "--hidden") || state.settings().start_hidden;
    if !hidden || !tray::supported() {
        show(app);
    }
    Ok(())
}

fn main() {
    // ssh запускает эту же программу, чтобы получить пароль для установки ключа.
    if arsenal_app::askpass::run_if_requested() {
        return;
    }
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| show(app)))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_global_shortcut::Builder::new().build())
        .plugin(tauri_plugin_autostart::Builder::new().args(["--hidden"]).build())
        .invoke_handler(tauri::generate_handler![api])
        .on_window_event(|w, e| {
            let Some(app) = w.try_state::<Arc<App>>() else { return };
            match e {
                WindowEvent::CloseRequested { api, .. } if tray::supported() => {
                    api.prevent_close();
                    let _ = w.hide();
                }
                WindowEvent::Resized(_) | WindowEvent::Focused(false)
                    if w.is_minimized().unwrap_or(false) && app.settings().lock_on_minimize =>
                {
                    app.lock_vault("minimize");
                }
                _ => {}
            }
        })
        .setup(|app| {
            let handle = app.handle().clone();
            if let Err(e) = start(&handle) {
                let text = format!("Arsenal не запустился: {e}");
                eprintln!("{text}");
                let quit = handle.clone();
                handle.dialog().message(text).title("Arsenal").kind(MessageDialogKind::Error).show(move |_| quit.exit(1));
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .unwrap_or_else(|e| {
            eprintln!("Arsenal не запустился: {e}");
            std::process::exit(1)
        });
    app.run(|app, e| {
        if let RunEvent::Exit = e {
            if let Some(state) = app.try_state::<Arc<App>>() {
                state.lock_vault("exit");
            }
            if let Some(shell) = app.try_state::<Arc<Shell>>() {
                shell.clear_clipboard();
            }
        }
    });
}
