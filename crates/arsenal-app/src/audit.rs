//! Журнал доступа. Каждая строка зашифрована отдельно и связана с предыдущей хешем,
//! поэтому удаление, перестановка или правка строк в середине обнаруживаются.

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
}

impl Audit {
    pub fn open(path: &Path, sealer: Sealer) -> Result<Self> {
        let db = Connection::open(path)?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.pragma_update(None, "synchronous", "FULL")?;
        db.execute("CREATE TABLE IF NOT EXISTS log (seq INTEGER PRIMARY KEY, data BLOB NOT NULL)", [])?;
        Ok(Self { db, sealer })
    }

    pub fn append(&mut self, event: Event) -> Result<i64> {
        let tx = self.db.transaction()?;
        let last: Option<(i64, Vec<u8>)> =
            tx.query_row("SELECT seq, data FROM log ORDER BY seq DESC LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
        let (seq, prev) = last.map_or((1, [0; 32]), |(s, d)| (s + 1, Sha256::digest(&d).into()));
        let plain = serde_json::to_vec(&Stored { time: Utc::now(), event, prev })?;
        tx.execute("INSERT INTO log VALUES (?1, ?2)", params![seq, self.sealer.seal(&seq.to_be_bytes(), &plain)])?;
        tx.commit()?;
        Ok(seq)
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
