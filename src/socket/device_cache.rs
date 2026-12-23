use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct CachedDevice {
    pub user: String,
    pub device: u16,
    pub server: String,
}

struct Entry {
    devices: Vec<CachedDevice>,
    expires_at: Instant,
}

/// TTL cache for user device lists mirroring `lib/Socket/device-cache.js`.
pub struct DeviceCache {
    ttl: Duration,
    entries: Mutex<HashMap<String, Entry>>,
}

impl DeviceCache {
    pub fn new(ttl_secs: u64) -> Self {
        Self {
            ttl: Duration::from_secs(ttl_secs),
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn get(&self, user: &str) -> Option<Vec<CachedDevice>> {
        let mut map = self.entries.lock().expect("lock poisoned");
        let entry = map.get(user)?;
        if Instant::now() >= entry.expires_at {
            map.remove(user);
            return None;
        }
        Some(entry.devices.clone())
    }

    pub fn set(&self, user: &str, devices: Vec<CachedDevice>) {
        let mut map = self.entries.lock().expect("lock poisoned");
        map.insert(
            user.to_string(),
            Entry {
                devices,
                expires_at: Instant::now() + self.ttl,
            },
        );
    }

    pub fn invalidate(&self, user: &str) {
        self.entries.lock().expect("lock poisoned").remove(user);
    }

    pub fn clear(&self) {
        self.entries.lock().expect("lock poisoned").clear();
    }
}
