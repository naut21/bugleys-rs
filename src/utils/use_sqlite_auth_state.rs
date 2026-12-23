use crate::error::{BugleysError, Result};
use crate::types::AuthenticationCreds;
use crate::utils::auth_utils::init_auth_creds;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{de::DeserializeOwned, Serialize};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Cross-process safe SQLite-backed authentication state store mirroring `useSqliteAuthState`.
#[derive(Clone)]
pub struct SqliteAuthState {
    conn: Arc<Mutex<Connection>>,
    pub creds: Arc<tokio::sync::Mutex<AuthenticationCreds>>,
}

impl SqliteAuthState {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        #[cfg(unix)]
        if path.as_ref() != Path::new(":memory:") {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .mode(0o600)
                .open(&path)?;
        }
        let conn =
            Connection::open(path).map_err(|e| BugleysError::Io(std::io::Error::other(e)))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn =
            Connection::open_in_memory().map_err(|e| BugleysError::Io(std::io::Error::other(e)))?;
        Self::init(conn)
    }

    fn init(mut conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS creds (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 data TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS keys (
                 type TEXT NOT NULL,
                 id TEXT NOT NULL,
                 data TEXT NOT NULL,
                 PRIMARY KEY (type, id)
             );",
        )
        .map_err(|e| BugleysError::Io(std::io::Error::other(e)))?;

        let transaction = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| BugleysError::Io(std::io::Error::other(e)))?;
        let existing: Option<String> = transaction
            .query_row("SELECT data FROM creds WHERE id = 1", [], |row| row.get(0))
            .optional()
            .map_err(|e| BugleysError::Io(std::io::Error::other(e)))?;

        let creds = match existing {
            Some(json_str) => serde_json::from_str(&json_str)?,
            None => {
                let fresh = init_auth_creds();
                let encoded = serde_json::to_string(&fresh)?;
                transaction
                    .execute(
                        "INSERT INTO creds (id, data) VALUES (1, ?1)",
                        params![encoded],
                    )
                    .map_err(|e| BugleysError::Io(std::io::Error::other(e)))?;
                fresh
            }
        };

        transaction
            .commit()
            .map_err(|e| BugleysError::Io(std::io::Error::other(e)))?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            creds: Arc::new(tokio::sync::Mutex::new(creds)),
        })
    }

    pub async fn save_creds(&self) -> Result<()> {
        let creds = self.creds.lock().await.clone();
        let encoded = serde_json::to_string(&creds)?;
        let conn = self.conn.lock().expect("lock poisoned");
        conn.execute(
            "INSERT INTO creds (id, data) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data",
            params![encoded],
        )
        .map_err(|e| BugleysError::Io(std::io::Error::other(e)))?;
        Ok(())
    }

    pub fn set_key<T: Serialize>(&self, key_type: &str, id: &str, value: &T) -> Result<()> {
        let encoded = serde_json::to_string(value)?;
        let conn = self.conn.lock().expect("lock poisoned");
        conn.execute(
            "INSERT INTO keys (type, id, data) VALUES (?1, ?2, ?3)
             ON CONFLICT(type, id) DO UPDATE SET data = excluded.data",
            params![key_type, id, encoded],
        )
        .map_err(|e| BugleysError::Io(std::io::Error::other(e)))?;
        Ok(())
    }

    pub fn get_key<T: DeserializeOwned>(&self, key_type: &str, id: &str) -> Result<Option<T>> {
        let conn = self.conn.lock().expect("lock poisoned");
        let raw: Option<String> = conn
            .query_row(
                "SELECT data FROM keys WHERE type = ?1 AND id = ?2",
                params![key_type, id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| BugleysError::Io(std::io::Error::other(e)))?;
        match raw {
            Some(s) => Ok(Some(serde_json::from_str(&s)?)),
            None => Ok(None),
        }
    }

    pub fn remove_key(&self, key_type: &str, id: &str) -> Result<()> {
        let conn = self.conn.lock().expect("lock poisoned");
        conn.execute(
            "DELETE FROM keys WHERE type = ?1 AND id = ?2",
            params![key_type, id],
        )
        .map_err(|e| BugleysError::Io(std::io::Error::other(e)))?;
        Ok(())
    }

    pub fn list_ids(&self, key_type: &str) -> Result<Vec<String>> {
        let conn = self.conn.lock().expect("lock poisoned");
        let mut stmt = conn
            .prepare("SELECT id FROM keys WHERE type = ?1 ORDER BY id")
            .map_err(|e| BugleysError::Io(std::io::Error::other(e)))?;
        let rows = stmt
            .query_map(params![key_type], |row| row.get::<_, String>(0))
            .map_err(|e| BugleysError::Io(std::io::Error::other(e)))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row.map_err(|e| BugleysError::Io(std::io::Error::other(e)))?);
        }
        Ok(ids)
    }

    pub fn save_signal_state(
        &self,
        snapshot: &crate::signal::SignalStateSnapshot,
    ) -> Result<()> {
        self.set_key("signal-state", "default", snapshot)
    }

    pub fn load_signal_state(&self) -> Result<Option<crate::signal::SignalStateSnapshot>> {
        self.get_key("signal-state", "default")
    }

    pub fn clear(&self) -> Result<()> {
        let conn = self.conn.lock().expect("lock poisoned");
        conn.execute_batch("DELETE FROM keys; DELETE FROM creds;")
            .map_err(|e| BugleysError::Io(std::io::Error::other(e)))?;
        Ok(())
    }
}
