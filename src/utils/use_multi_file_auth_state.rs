use crate::error::{BugleysError, Result};
use crate::types::AuthenticationCreds;
use crate::utils::auth_utils::init_auth_creds;
use serde::{de::DeserializeOwned, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Mutex;

/// Escapes path separators and colons matching `fixFileName` in `use-multi-file-auth-state.js`.
pub fn fix_file_name(file: &str) -> String {
    file.replace(['/', '\\'], "__").replace(':', "-")
}

/// Atomic file-per-key authentication state store mirroring `useMultiFileAuthState`.
#[derive(Clone)]
pub struct MultiFileAuthState {
    pub folder: PathBuf,
    pub creds: Arc<Mutex<AuthenticationCreds>>,
    file_locks: Arc<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>>,
}

impl MultiFileAuthState {
    pub async fn open(folder: impl AsRef<Path>) -> Result<Self> {
        let folder = folder.as_ref().to_path_buf();
        let mut dir = tokio::fs::DirBuilder::new();
        #[cfg(unix)]
        dir.mode(0o700);
        dir.recursive(true).create(&folder).await?;
        let file_locks = Arc::new(Mutex::new(HashMap::new()));
        let store = Self {
            folder: folder.clone(),
            creds: Arc::new(Mutex::new(init_auth_creds())),
            file_locks,
        };
        if let Some(loaded) = store.read_data::<AuthenticationCreds>("creds.json").await? {
            *store.creds.lock().await = loaded;
        } else {
            let current = store.creds.lock().await.clone();
            store.write_data("creds.json", &current).await?;
        }
        Ok(store)
    }

    async fn lock_for(&self, path: &Path) -> Arc<Mutex<()>> {
        let mut map = self.file_locks.lock().await;
        map.entry(path.to_path_buf())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    pub async fn write_data<T: Serialize>(&self, file: &str, data: &T) -> Result<()> {
        let path = self.folder.join(fix_file_name(file));
        let tmp_path = self
            .folder
            .join(format!(".{:032x}.tmp", rand::random::<u128>()));
        let lock = self.lock_for(&path).await;
        let _guard = lock.lock().await;

        let encoded = serde_json::to_vec_pretty(data)?;
        use tokio::io::AsyncWriteExt;
        let mut options = tokio::fs::OpenOptions::new();
        #[cfg(unix)]
        options.mode(0o600);
        let mut output = options.write(true).create_new(true).open(&tmp_path).await?;
        let result = async {
            output.write_all(&encoded).await?;
            output.sync_all().await?;
            drop(output);
            tokio::fs::rename(&tmp_path, &path).await
        }
        .await;
        if result.is_err() {
            let _ = tokio::fs::remove_file(tmp_path).await;
        }
        result.map_err(BugleysError::Io)
    }

    pub async fn read_data<T: DeserializeOwned>(&self, file: &str) -> Result<Option<T>> {
        let path = self.folder.join(fix_file_name(file));
        let lock = self.lock_for(&path).await;
        let _guard = lock.lock().await;

        let bytes = match tokio::fs::read(&path).await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(BugleysError::Io(e)),
        };

        let value = serde_json::from_slice(&bytes).map_err(|e| BugleysError::AuthFileCorrupt {
            path: path.display().to_string(),
            message: e.to_string(),
        })?;
        Ok(Some(value))
    }

    pub async fn remove_data(&self, file: &str) -> Result<()> {
        let path = self.folder.join(fix_file_name(file));
        let lock = self.lock_for(&path).await;
        let _guard = lock.lock().await;

        match tokio::fs::remove_file(&path).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(BugleysError::Io(e)),
        }
    }

    pub async fn save_creds(&self) -> Result<()> {
        let creds = self.creds.lock().await.clone();
        self.write_data("creds.json", &creds).await
    }

    pub async fn save_signal_state(
        &self,
        snapshot: &crate::signal::SignalStateSnapshot,
    ) -> Result<()> {
        self.write_data("signal-state.json", snapshot).await
    }

    pub async fn load_signal_state(&self) -> Result<Option<crate::signal::SignalStateSnapshot>> {
        self.read_data("signal-state.json").await
    }

    pub async fn list_ids(&self, key_type: &str) -> Result<Vec<String>> {
        let prefix = format!("{key_type}-");
        let mut dir = tokio::fs::read_dir(&self.folder).await?;
        let mut ids = Vec::new();
        while let Some(entry) = dir.next_entry().await? {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(&prefix) && name.ends_with(".json") {
                if key_type == "sender-key" && name.starts_with("sender-key-memory-") {
                    continue;
                }
                let id = &name[prefix.len()..name.len() - 5];
                ids.push(id.to_string());
            }
        }
        Ok(ids)
    }
}
