//! Наблюдение за блокировкой экрана и уходом в сон.

/// Запускает наблюдение. `on_lock` вызывается из отдельного потока.
pub fn watch(on_lock: impl Fn() + Send + Sync + 'static) {
    imp::watch(std::sync::Arc::new(on_lock));
}

/// Есть ли на рабочем столе программа, которая показывает значки трея.
#[cfg(all(unix, not(target_os = "macos")))]
pub fn tray_available() -> bool {
    let check = async {
        let bus = zbus::Connection::session().await?;
        let p = zbus::Proxy::new(&bus, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus").await?;
        p.call::<_, _, bool>("NameHasOwner", &("org.kde.StatusNotifierWatcher",)).await
    };
    let run = || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().ok()?;
        rt.block_on(async { tokio::time::timeout(std::time::Duration::from_secs(2), check).await }).ok()?.ok()
    };
    std::thread::scope(|s| s.spawn(run).join()).ok().flatten().unwrap_or(false)
}

type Callback = std::sync::Arc<dyn Fn() + Send + Sync>;

#[cfg(windows)]
mod imp {
    use std::cell::RefCell;

    use windows::{
        Win32::{
            Foundation::{HWND, LPARAM, LRESULT, WPARAM},
            System::{
                LibraryLoader::GetModuleHandleW,
                RemoteDesktop::{NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification},
            },
            UI::WindowsAndMessaging::*,
        },
        core::w,
    };

    use super::Callback;

    thread_local!(static CALLBACK: RefCell<Option<Callback>> = const { RefCell::new(None) });

    const SESSION_LOCK: usize = 7; // WTS_SESSION_LOCK
    const SUSPEND: usize = 4; // PBT_APMSUSPEND

    unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        if (msg == WM_WTSSESSION_CHANGE && wp.0 == SESSION_LOCK) || (msg == WM_POWERBROADCAST && wp.0 == SUSPEND) {
            CALLBACK.with(|c| {
                if let Some(f) = c.borrow().as_ref() {
                    f();
                }
            });
        }
        // SAFETY: параметры переданы системой без изменений.
        unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
    }

    pub fn watch(f: Callback) {
        std::thread::spawn(move || {
            CALLBACK.with(|c| *c.borrow_mut() = Some(f));
            // SAFETY: обычное скрытое окно; все указатели живут дольше вызовов, цикл сообщений в этом же потоке.
            // Окно верхнего уровня, а не message-only: последнее не получает WM_POWERBROADCAST.
            unsafe {
                let Ok(module) = GetModuleHandleW(None) else { return };
                let class = w!("ArsenalSessionWatch");
                let wc =
                    WNDCLASSW { lpfnWndProc: Some(proc), hInstance: module.into(), lpszClassName: class, ..Default::default() };
                if RegisterClassW(&wc) == 0 {
                    return;
                }
                let style = WINDOW_STYLE::default();
                let Ok(hwnd) =
                    CreateWindowExW(Default::default(), class, class, style, 0, 0, 0, 0, None, None, Some(module.into()), None)
                else {
                    return;
                };
                let _ = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
                let mut msg = MSG::default();
                while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                    DispatchMessageW(&msg);
                }
            }
        });
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::time::Duration;

    use core_foundation::{
        base::TCFType,
        boolean::CFBoolean,
        dictionary::{CFDictionary, CFDictionaryRef},
        string::CFString,
    };

    use super::Callback;

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGSessionCopyCurrentDictionary() -> CFDictionaryRef;
    }

    fn locked() -> bool {
        // SAFETY: функция возвращает NULL или словарь, владение которым переходит к нам.
        let d: CFDictionary<CFString, core_foundation::base::CFType> = unsafe {
            let d = CGSessionCopyCurrentDictionary();
            if d.is_null() {
                return false;
            }
            TCFType::wrap_under_create_rule(d)
        };
        let key = CFString::from_static_string("CGSSessionScreenIsLocked");
        d.find(&key).and_then(|v| v.downcast::<CFBoolean>()).is_some_and(bool::from)
    }

    pub fn watch(f: Callback) {
        std::thread::spawn(move || {
            let mut before = false;
            loop {
                let now = locked();
                if now && !before {
                    f();
                }
                before = now;
                std::thread::sleep(Duration::from_secs(2));
            }
        });
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod imp {
    use futures_util::StreamExt;
    use zbus::{Connection, MatchRule, Message, MessageStream, OwnedObjectPath, Proxy, message::Type};

    use super::Callback;

    /// Слушает сигнал; `accept` решает, означает ли он блокировку.
    async fn listen(
        bus: Connection,
        interface: &str,
        member: &str,
        f: Callback,
        accept: impl Fn(&Message) -> bool,
    ) -> zbus::Result<()> {
        let rule = MatchRule::builder().msg_type(Type::Signal).interface(interface).member(member).build()?;
        let mut messages = MessageStream::for_match_rule(rule, &bus, None).await?;
        while let Some(m) = messages.next().await {
            if m.is_ok_and(|m| accept(&m)) {
                f();
            }
        }
        Ok(())
    }

    fn flag(m: &Message) -> bool {
        m.body().deserialize::<bool>().unwrap_or(false)
    }

    async fn own_session(bus: &Connection) -> zbus::Result<OwnedObjectPath> {
        let manager = "org.freedesktop.login1.Manager";
        let p = Proxy::new(bus, "org.freedesktop.login1", "/org/freedesktop/login1", manager).await?;
        p.call("GetSessionByPID", &(std::process::id(),)).await
    }

    async fn system(f: Callback) -> zbus::Result<()> {
        let bus = Connection::system().await?;
        let own = own_session(&bus).await.ok();
        // Если свой сеанс узнать не удалось, лучше заблокироваться лишний раз.
        let ours = |m: &Message| own.as_ref().is_none_or(|o| m.header().path().is_some_and(|p| p.as_str() == o.as_str()));
        let (a, b) = tokio::join!(
            listen(bus.clone(), "org.freedesktop.login1.Session", "Lock", f.clone(), ours),
            listen(bus.clone(), "org.freedesktop.login1.Manager", "PrepareForSleep", f, flag),
        );
        a.and(b)
    }

    async fn session(f: Callback) -> zbus::Result<()> {
        let bus = Connection::session().await?;
        let (a, b) = tokio::join!(
            listen(bus.clone(), "org.freedesktop.ScreenSaver", "ActiveChanged", f.clone(), flag),
            listen(bus.clone(), "org.gnome.ScreenSaver", "ActiveChanged", f, flag),
        );
        a.and(b)
    }

    pub fn watch(f: Callback) {
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build();
            let Ok(rt) = rt else { return };
            rt.block_on(async { drop(tokio::join!(system(f.clone()), session(f))) });
        });
    }

    #[cfg(test)]
    mod tests {
        use std::{
            sync::{Arc, mpsc},
            time::Duration,
        };

        /// Нужна сеансовая шина D-Bus (см. dev/desktop-test.sh).
        #[test]
        fn screensaver_signal_locks() {
            if std::env::var_os("ARSENAL_SECRET_SERVICE").is_none() {
                return;
            }
            let (tx, rx) = mpsc::channel();
            super::watch(Arc::new(move || tx.send(()).unwrap_or_default()));
            std::thread::sleep(Duration::from_secs(1));
            let send = |v: &str| {
                let path = "/org/freedesktop/ScreenSaver";
                let args = ["--type=signal", path, "org.freedesktop.ScreenSaver.ActiveChanged", v];
                assert!(std::process::Command::new("dbus-send").args(args).status().unwrap().success());
            };
            send("boolean:false");
            assert!(rx.recv_timeout(Duration::from_secs(1)).is_err());
            send("boolean:true");
            assert!(rx.recv_timeout(Duration::from_secs(5)).is_ok());
        }
    }
}
