//! Ответ на запрос пароля ssh. Пароль передаётся один раз по закрытому каналу,
//! а не через аргументы или переменные окружения.

use arsenal_core::ipc;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const VAR: &str = "ARSENAL_ASKPASS";
/// Одноразовый ключ: пароль получает только процесс, которому передали это окружение,
/// а не первый, кто нашёл канал по имени.
pub const KEY: &str = "ARSENAL_ASKPASS_KEY";
const KEY_LEN: usize = 32;

/// Вызывается в начале `main` оболочки и CLI. Возвращает `true`, если процесс запущен ради ответа.
pub fn run_if_requested() -> bool {
    let Ok(endpoint) = std::env::var(VAR) else { return false };
    let answer = tokio::runtime::Builder::new_current_thread().enable_all().build().and_then(|rt| {
        rt.block_on(async {
            let mut s = ipc::connect(&endpoint).await?;
            s.write_all(std::env::var(KEY).unwrap_or_default().as_bytes()).await?;
            s.flush().await?;
            let mut buf = Zeroizing::new(String::new());
            s.read_to_string(&mut buf).await?;
            Ok(buf)
        })
    });
    match answer {
        Ok(p) if !p.is_empty() => println!("{}", p.as_str()),
        _ => std::process::exit(1),
    }
    true
}

pub struct Responder {
    pub endpoint: String,
    pub key: String,
    task: tokio::task::JoinHandle<()>,
}

impl Responder {
    pub fn start(password: Zeroizing<String>) -> std::io::Result<Self> {
        let endpoint = ipc::endpoint(&format!("p{}", &Uuid::new_v4().simple().to_string()[..16]))?;
        let mut listener = ipc::Listener::bind(&endpoint)?;
        let key = Uuid::new_v4().simple().to_string();
        debug_assert_eq!(key.len(), KEY_LEN);
        let expected = key.clone();
        let task = tokio::spawn(async move {
            // Подключившийся без ключа пароль не получает, а настоящий помощник может прийти следом.
            while let Ok(mut s) = listener.accept().await {
                let mut got = [0u8; KEY_LEN];
                let read = tokio::time::timeout(std::time::Duration::from_secs(5), s.read_exact(&mut got)).await;
                if !matches!(read, Ok(Ok(_))) || !bool::from(got.ct_eq(expected.as_bytes())) {
                    continue;
                }
                let _ = s.write_all(password.as_bytes()).await;
                let _ = s.flush().await;
                let _ = s.shutdown().await;
                // Клиент named pipe должен успеть прочитать данные до закрытия канала.
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                break;
            }
        });
        Ok(Self { endpoint, key, task })
    }
}

impl Drop for Responder {
    fn drop(&mut self) {
        self.task.abort();
    }
}
