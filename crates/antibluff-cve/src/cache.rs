use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub(crate) struct TimedCache<T> {
    ttl: Duration,
    max_entries: usize,
    map: Mutex<HashMap<String, (Instant, T)>>,
}

impl<T: Clone> TimedCache<T> {
    #[must_use]
    pub(crate) fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries,
            map: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn get(&self, key: &str) -> Option<T> {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let (at, _) = map.get(key)?;
        if at.elapsed() > self.ttl {
            map.remove(key);
            return None;
        }
        map.get(key).map(|(_, value)| value.clone())
    }

    pub(crate) fn insert(&self, key: String, value: T) {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= self.max_entries {
            map.clear();
        }
        map.insert(key, (Instant::now(), value));
    }
}
