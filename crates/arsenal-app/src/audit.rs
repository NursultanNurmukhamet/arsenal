//! Журнал доступа. Каждая строка зашифрована отдельно и связана с предыдущей хешем,
//! поэтому удаление, перестановка или правка строк в середине обнаруживаются.
//!
//! Усечение хвоста и удаление файла цепочка сама не видит. Для этого номер и хеш последней строки
//! («голова») закрепляются в самом хранилище KDBX (см. `Open::set_anchor`), а пока журнал открыт,
//! голова хранится в памяти и сверяется перед каждой записью.

use std::path::Path;

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{error::Result, sealed::Sealer};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Event {
    pub actor: String,
    pub action: String,
    pub entry: Option<Uuid>,
    pub entry_title: Option<String>,
    pub detail: String,
    pub outcome: String,
    pub approved: Option<bool>,
    /// Идентификатор агента ИИ, если действие выполнил он.
    #[serde(default)]
    pub agent: Option<Uuid>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Row {
    pub seq: i64,
    pub time: DateTime<Utc>,
    #[serde(flatten)]
    pub event: Event,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    time: DateTime<Utc>,
    event: Event,
    prev: [u8; 32],
}

pub struct Audit {
    db: Connection,
    sealer: Sealer,
    /// Номер и хеш последней строки, как их видел этот процесс.
    head: (i64, [u8; 32]),
    /// Журнал расходится с закреплённой головой: строки удалены или файл заменён.
    gap: bool,
}

fn read_head(db: &Connection) -> Result<(i64, [u8; 32])> {
    let last: Option<(i64, Vec<u8>)> =
        db.query_row("SELECT seq, data FROM log ORDER BY seq DESC LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
    Ok(last.map_or((0, [0; 32]), |(s, d)| (s, Sha256::digest(&d).into())))
}

impl Audit {
    pub fn open(path: &Path, sealer: Sealer) -> Result<Self> {
        let db = Connection::open(path)?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.pragma_update(None, "synchronous", "FULL")?;
        db.execute("CREATE TABLE IF NOT EXISTS log (seq INTEGER PRIMARY KEY, data BLOB NOT NULL)", [])?;
        let head = read_head(&db)?;
        Ok(Self { db, sealer, head, gap: false })
    }

    pub fn append(&mut self, event: Event) -> Result<i64> {
        let tx = self.db.transaction()?;
        let (last, prev) = read_head(&tx)?;
        // Файл изменили, пока журнал открыт: кроме этого процесса, в него никто не пишет.
        if (last, prev) != self.head {
            self.gap = true;
        }
        let seq = last + 1;
        let plain = serde_json::to_vec(&Stored { time: Utc::now(), event, prev })?;
        let sealed = self.sealer.seal(&seq.to_be_bytes(), &plain);
        tx.execute("INSERT INTO log VALUES (?1, ?2)", params![seq, sealed])?;
        tx.commit()?;
        self.head = (seq, Sha256::digest(&sealed).into());
        Ok(seq)
    }

    /// Номер и хеш последней строки; `(0, нули)` для пустого журнала.
    pub fn head(&self) -> (i64, [u8; 32]) {
        self.head
    }

    /// Есть ли в журнале строка `seq` с таким хешем. Так проверяется закреплённая голова:
    /// журнал мог вырасти, но не мог потерять эту строку.
    pub fn contains(&self, seq: i64, hash: &[u8; 32]) -> Result<bool> {
        if seq == 0 {
            return Ok(true);
        }
        let data: Option<Vec<u8>> = self.db.query_row("SELECT data FROM log WHERE seq = ?1", [seq], |r| r.get(0)).optional()?;
        Ok(data.is_some_and(|d| <[u8; 32]>::from(Sha256::digest(&d)) == *hash))
    }

    pub fn mark_gap(&mut self) {
        self.gap = true;
    }

    fn decode(&self, seq: i64, data: &[u8]) -> Result<Stored> {
        Ok(serde_json::from_slice(&self.sealer.open(&seq.to_be_bytes(), data)?)?)
    }

    /// От новых к старым.
    pub fn list(&self, limit: usize, before: Option<i64>, agent: Option<Uuid>) -> Result<Vec<Row>> {
        let mut st = self.db.prepare("SELECT seq, data FROM log WHERE seq < ?1 ORDER BY seq DESC")?;
        let mut rows = st.query([before.unwrap_or(i64::MAX)])?;
        let mut out = vec![];
        while let Some(r) = rows.next()? {
            if out.len() >= limit {
                break;
            }
            let (seq, data): (i64, Vec<u8>) = (r.get(0)?, r.get(1)?);
            let s = self.decode(seq, &data)?;
            if agent.is_none() || s.event.agent == agent {
                out.push(Row { seq, time: s.time, event: s.event });
            }
        }
        Ok(out)
    }

    /// Проверяет всю цепочку. Возвращает число строк и признак целостности.
    pub fn verify(&self) -> Result<(usize, bool)> {
        let mut st = self.db.prepare("SELECT seq, data FROM log ORDER BY seq")?;
        let mut rows = st.query([])?;
        let (mut count, mut prev) = (0, [0u8; 32]);
        if self.gap {
            let total: i64 = self.db.query_row("SELECT COUNT(*) FROM log", [], |r| r.get(0))?;
            return Ok((total as usize, false));
        }
        while let Some(r) = rows.next()? {
            let (seq, data): (i64, Vec<u8>) = (r.get(0)?, r.get(1)?);
            count += 1;
            match self.decode(seq, &data) {
                Ok(s) if s.prev == prev && seq == count as i64 => prev = Sha256::digest(&data).into(),
                _ => return Ok((count, false)),
            }
        }
        Ok((count, true))
    }
}
