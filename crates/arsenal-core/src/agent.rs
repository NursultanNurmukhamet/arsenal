//! Собственный ssh-agent. Ключи живут только в памяти процесса и исчезают по таймеру.
//! Реализованы два запроса протокола: список ключей и подпись. Остальные отклоняются:
//! добавлять и удалять ключи может только Arsenal.

use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use serde::Serialize;
use signature::Signer;
use ssh_key::{HashAlg, PrivateKey, Signature, private::KeypairData};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::{
    error::{Error, Result},
    ipc::{self, Listener, read_frame, write_frame},
};

const FAILURE: u8 = 5;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const RSA_SHA2_256: u32 = 2;
const RSA_SHA2_512: u32 = 4;
const MAX_FRAME: usize = 256 * 1024;

struct Loaded {
    entry: Uuid,
    key: PrivateKey,
    blob: Vec<u8>,
    comment: String,
    deadline: Instant,
    expires: DateTime<Utc>,
}

impl Loaded {
    /// Две шкалы времени: монотонная не идёт во время сна на части систем,
    /// а системные часы можно перевести назад.
    fn alive(&self) -> bool {
        Instant::now() < self.deadline && Utc::now() < self.expires
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LoadedView {
    pub entry: Uuid,
    pub comment: String,
    pub expires: DateTime<Utc>,
}

/// Набор загруженных ключей. Клоны разделяют состояние.
#[derive(Clone, Default)]
pub struct KeyRing(Arc<Mutex<Vec<Loaded>>>);

impl KeyRing {
    /// Загружает расшифрованный ключ. Повторная загрузка обновляет срок.
    pub fn add(&self, entry: Uuid, key: PrivateKey, comment: &str, ttl: Duration) -> Result<DateTime<Utc>> {
        if key.is_encrypted() {
            return Err(Error::Ssh("ключ зашифрован, нужна парольная фраза".into()));
        }
        if ttl.is_zero() || ttl > Duration::from_secs(30 * 24 * 3600) {
            return Err(Error::Invalid("срок ключа в агенте должен быть от 1 секунды до 30 дней".into()));
        }
        let blob = key.public_key().to_bytes().map_err(|e| Error::Ssh(e.to_string()))?;
        let expires = Utc::now() + ttl;
        let mut keys = self.lock();
        keys.retain(|k| k.entry != entry && k.blob != blob);
        keys.push(Loaded { entry, key, blob, comment: comment.to_owned(), deadline: Instant::now() + ttl, expires });
        Ok(expires)
    }

    pub fn remove(&self, entry: Uuid) -> bool {
        let mut keys = self.lock();
        let before = keys.len();
        keys.retain(|k| k.entry != entry);
        before != keys.len()
    }

    /// Вызывается при блокировке хранилища и аварийном стопе.
    pub fn clear(&self) {
        self.lock().clear();
    }

    pub fn list(&self) -> Vec<LoadedView> {
        self.lock().iter().map(|k| LoadedView { entry: k.entry, comment: k.comment.clone(), expires: k.expires }).collect()
    }

    /// Доступ к списку всегда сначала удаляет просроченные ключи.
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Loaded>> {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(Loaded::alive);
        g
    }

    /// Ответ на один запрос протокола ssh-agent.
    pub fn handle(&self, request: &[u8]) -> Vec<u8> {
        self.try_handle(request).unwrap_or_else(|| vec![FAILURE])
    }

    /// Название ключа, если это запрос подписи загруженным ключом.
    fn signer(&self, request: &[u8]) -> Option<String> {
        let (&SIGN_REQUEST, mut body) = request.split_first()? else { return None };
        let blob = take(&mut body)?;
        self.lock().iter().find(|k| k.blob == blob).map(|k| k.comment.clone())
    }

    fn try_handle(&self, request: &[u8]) -> Option<Vec<u8>> {
        let (&kind, mut body) = request.split_first()?;
        match kind {
            REQUEST_IDENTITIES => {
                let keys = self.lock();
                let mut out = vec![IDENTITIES_ANSWER];
                out.extend_from_slice(&(keys.len() as u32).to_be_bytes());
                for k in keys.iter() {
                    put(&mut out, &k.blob);
                    put(&mut out, k.comment.as_bytes());
                }
                Some(out)
            }
            SIGN_REQUEST => {
                let blob = take(&mut body)?;
                let data = take(&mut body)?;
                let flags = u32::from_be_bytes(body.get(..4)?.try_into().ok()?);
                let keys = self.lock();
                let key = &keys.iter().find(|k| k.blob == blob)?.key;
                let signature = sign(key, data, flags)?;
                let mut out = vec![SIGN_RESPONSE];
                let mut inner = Vec::new();
                put(&mut inner, signature.algorithm().as_str().as_bytes());
                put(&mut inner, signature.as_bytes());
                put(&mut out, &inner);
                Some(out)
            }
            _ => None,
        }
    }
}

fn sign(key: &PrivateKey, data: &[u8], flags: u32) -> Option<Signature> {
    match key.key_data() {
        KeypairData::Rsa(rsa) => {
            let hash = if flags & RSA_SHA2_512 != 0 {
                HashAlg::Sha512
            } else if flags & RSA_SHA2_256 != 0 {
                HashAlg::Sha256
            } else {
                return None; // подпись SHA-1 небезопасна
            };
            (rsa, Some(hash)).try_sign(data).ok()
        }
        _ => key.try_sign(data).ok(),
    }
}

fn put(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

fn take<'a>(buf: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = u32::from_be_bytes(buf.get(..4)?.try_into().ok()?) as usize;
    let data = buf.get(4..4usize.checked_add(len)?)?;
    *buf = &buf[4 + len..];
    Some(data)
}

/// Спрашивает владельца перед подписью. Аргумент — название ключа.
pub type Confirm = Arc<dyn Fn(String) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// Работающий агент. При уничтожении канал закрывается, а ключи удаляются.
pub struct Agent {
    pub ring: KeyRing,
    endpoint: String,
    task: JoinHandle<()>,
}

impl Agent {
    /// Вызывать внутри среды tokio.
    pub fn start(endpoint: &str) -> io::Result<Self> {
        Self::start_with(endpoint, None)
    }

    pub fn start_with(endpoint: &str, confirm: Option<Confirm>) -> io::Result<Self> {
        let mut listener = Listener::bind(endpoint)?;
        let ring = KeyRing::default();
        let shared = ring.clone();
        let task = tokio::spawn(async move {
            let mut sweep = tokio::time::interval(Duration::from_secs(1));
            let mut clients = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    // Просроченный ключ стирается из памяти, даже если к агенту никто не обращается.
                    _ = sweep.tick() => drop(shared.lock()),
                    Some(_) = clients.join_next() => {}
                    conn = listener.accept() => match conn {
                        Ok(mut s) => {
                            let (ring, confirm) = (shared.clone(), confirm.clone());
                            clients.spawn(async move {
                                while let Ok(Some(req)) = read_frame(&mut s, MAX_FRAME).await {
                                    let allowed = match (&confirm, ring.signer(&req)) {
                                        (Some(ask), Some(name)) => ask(name).await,
                                        _ => true,
                                    };
                                    let answer = if allowed { ring.handle(&req) } else { vec![FAILURE] };
                                    if write_frame(&mut s, &answer).await.is_err() {
                                        break;
                                    }
                                }
                            });
                        }
                        Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                    },
                }
            }
        });
        Ok(Self { ring, endpoint: endpoint.to_owned(), task })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn default_endpoint() -> io::Result<String> {
        ipc::endpoint("ssh-agent")
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        self.task.abort();
        self.ring.clear();
    }
}
