use snm_core::cache::LruCache;
use std::collections::BTreeMap;

#[test]
fn accessors_mutation_iteration_and_removal_follow_the_lru_contract() {
    let mut cache = LruCache::new(2);
    assert_eq!(cache.capacity(), 2);
    assert!(cache.is_empty());

    assert_eq!(cache.insert("alpha".to_string(), 1), None);
    assert_eq!(cache.insert("beta".to_string(), 2), None);
    assert!(cache.contains_key("alpha"));
    assert!(!cache.contains_key("gamma"));

    *cache.peek_mut("beta").expect("beta is present") = 20;
    assert_eq!(cache.insert("gamma".to_string(), 3), None);
    assert!(!cache.contains_key("alpha"));
    assert_eq!(cache.peek("beta"), Some(&20));
    assert_eq!(cache.peek("gamma"), Some(&3));

    *cache.get_mut("beta").expect("beta is present") += 1;
    assert_eq!(cache.insert("delta".to_string(), 4), None);
    assert!(!cache.contains_key("gamma"));
    assert_eq!(cache.get_cloned("beta"), Some(21));
    assert_eq!(cache.get_cloned("delta"), Some(4));

    let iterated = cache
        .iter()
        .map(|(key, value)| (key.clone(), *value))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        iterated,
        BTreeMap::from([("beta".to_string(), 21), ("delta".to_string(), 4)])
    );
    let mut values = cache.values().copied().collect::<Vec<_>>();
    values.sort_unstable();
    assert_eq!(values, vec![4, 21]);

    assert_eq!(cache.remove("beta"), Some(21));
    assert_eq!(cache.remove("beta"), None);
    assert_eq!(cache.len(), 1);
    cache.clear();
    assert!(cache.is_empty());
    assert_eq!(cache.remove("delta"), None);
}
