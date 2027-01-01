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
