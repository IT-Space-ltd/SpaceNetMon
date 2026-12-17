use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;

#[derive(Clone, Debug)]
struct LruEntry<V> {
    value: V,
    last_access: u64,
}

/// A small generic least-recently-used cache with a hard entry bound.
///
/// Eviction scans the bounded map, so insertion into a full cache is O(capacity).
/// That trade is deliberate for the small operator-visible caches in SpaceNetMon:
/// it avoids an extra linked-list/index allocation per entry and keeps the data
/// structure simple enough to reuse in daemon hot paths without new dependencies.
#[derive(Clone, Debug)]
pub struct LruCache<K, V> {
    entries: HashMap<K, LruEntry<V>>,
    clock: u64,
    max_entries: usize,
}

impl<K, V> LruCache<K, V>
where
    K: Eq + Hash + Clone,
{
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            clock: 0,
            max_entries,
        }
    }

    pub fn capacity(&self) -> usize {
        self.max_entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.entries.contains_key(key)
    }

    /// Return a value without changing eviction order.
    pub fn peek<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.entries.get(key).map(|entry| &entry.value)
    }

    /// Return a mutable value without changing eviction order.
    pub fn peek_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.entries.get_mut(key).map(|entry| &mut entry.value)
    }

    /// Return a value and mark it as most recently used.
    pub fn get<Q>(&mut self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.touch_key(key)?;
        self.entries.get(key).map(|entry| &entry.value)
    }

    /// Return a mutable value and mark it as most recently used.
    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.touch_key(key)?;
        self.entries.get_mut(key).map(|entry| &mut entry.value)
    }

    pub fn get_cloned<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
        V: Clone,
    {
        self.get(key).cloned()
    }

    /// Insert or replace a value. When the cache is full, exactly one least
    /// recently used entry is evicted; the whole cache is never cleared.
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        self.clock = self.clock.wrapping_add(1);
        if let Some(existing) = self.entries.get_mut(&key) {
            existing.last_access = self.clock;
            return Some(std::mem::replace(&mut existing.value, value));
        }
        if self.max_entries == 0 {
            return None;
        }
        while self.entries.len() >= self.max_entries {
            let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_access)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            self.entries.remove(&oldest_key);
        }
        self.entries.insert(
            key,
            LruEntry {
                value,
                last_access: self.clock,
            },
        );
        None
    }

    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.entries.remove(key).map(|entry| entry.value)
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        self.entries
            .retain(|key, entry| keep(key, &mut entry.value));
    }

    /// Immutable iteration in unspecified order. Iterating does not change
    /// eviction order.
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.entries.iter().map(|(key, entry)| (key, &entry.value))
    }

    /// Immutable value iteration in unspecified order.
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.entries.values().map(|entry| &entry.value)
    }

    fn touch_key<Q>(&mut self, key: &Q) -> Option<()>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        if !self.entries.contains_key(key) {
            return None;
        }
        self.clock = self.clock.wrapping_add(1);
        if let Some(entry) = self.entries.get_mut(key) {
            entry.last_access = self.clock;
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::LruCache;

    #[test]
    fn full_cache_evicts_least_recently_used_entry_incrementally() {
        let mut cache = LruCache::new(2);
        cache.insert("a".to_string(), 1);
        cache.insert("b".to_string(), 2);
        assert_eq!(cache.get("a"), Some(&1));
        cache.insert("c".to_string(), 3);
        assert_eq!(cache.peek("a"), Some(&1));
        assert_eq!(cache.peek("b"), None);
        assert_eq!(cache.peek("c"), Some(&3));
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn zero_capacity_never_stores_entries() {
        let mut cache = LruCache::new(0);
        cache.insert("a".to_string(), 1);
        assert!(cache.is_empty());
    }

    #[test]
    fn retain_does_not_clear_unrelated_entries() {
        let mut cache = LruCache::new(4);
        cache.insert("keep".to_string(), 1);
        cache.insert("drop".to_string(), 2);
        cache.retain(|key, _| key == "keep");
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.peek("keep"), Some(&1));
    }
}
