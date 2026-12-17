//! Буфер обмена с автоматической очисткой (3.6.5).

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use sha2::{Digest, Sha256};

use crate::{Result, text};

#[derive(Default)]
struct Inner {
    /// Держится открытым: в X11 содержимое живёт, пока жив владелец.
    board: Option<arboard::Clipboard>,
    /// Хеш последнего скопированного секрета. Сам секрет здесь не хранится.
    last: Option<[u8; 32]>,
}

#[derive(Clone, Default)]
pub struct Clipboard {
    inner: Arc<Mutex<Inner>>,
    turn: Arc<AtomicU64>,
}

fn hash(s: &str) -> [u8; 32] {
    Sha256::digest(s.as_bytes()).into()
}

fn put(board: &mut arboard::Clipboard, s: &str) -> std::result::Result<(), arboard::Error> {
    let set = board.set();
    #[cfg(windows)]
    let set = {
        use arboard::SetExtWindows;
        set.exclude_from_history().exclude_from_cloud().exclude_from_monitoring()
    };
    #[cfg(target_os = "macos")]
    let set = {
        use arboard::SetExtApple;
        set.exclude_from_history()
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let set = {
        use arboard::SetExtLinux;
        set.exclude_from_history()
    };
    set.text(s)
}

impl Clipboard {
    pub fn copy(&self, s: &str, seconds: u32) -> Result<()> {
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.board.is_none() {
                g.board = Some(arboard::Clipboard::new().map_err(|e| format!("буфер обмена недоступен: {e}"))?);
            }
            let board = g.board.as_mut().expect("создан выше");
            if let Err(e) = put(board, s) {
                g.board = None;
                return Err(format!("не удалось скопировать: {e}"));
            }
            g.last = Some(hash(s));
        }
        let turn = self.turn.fetch_add(1, Ordering::SeqCst) + 1;
        let me = self.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(seconds.into()));
            // Новое копирование продлевает срок, старый таймер тогда ничего не делает.
            if me.turn.load(Ordering::SeqCst) == turn {
                let _ = me.clear();
            }
        });
        Ok(())
    }

    /// Очищает буфер, только если в нём всё ещё наш секрет.
    pub fn clear(&self) -> Result<()> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(last) = g.last.take() else { return Ok(()) };
        let Some(board) = g.board.as_mut() else { return Ok(()) };
        let now = board.get_text().map(zeroize::Zeroizing::new);
        if now.is_ok_and(|t| hash(&t) == last) {
            board.clear().map_err(text)?;
        }
        Ok(())
    }
}
