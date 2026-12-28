use crate::*;

pub(crate) fn compile_blacklist_snapshot(
    db: &Db,
    shared: &scorecard::SharedBlacklistMatcher,
    seed_in_progress: &AtomicBool,
) -> BlacklistSnapshot {
    while seed_in_progress.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(25));
    }
    loop {
        let revision = db.blacklist_revision();
        let mut matcher = BlacklistMatcher::default();
        let mut preview = Vec::new();
        let mut feed_stats = BTreeMap::<String, (usize, usize, i64, i64)>::new();
        let mut threat_indicator_sources = firewall_ui::ThreatIndicatorSourceMap::new();
        let mut threat_source_interner = HashMap::<String, Arc<str>>::new();
        let shared_current = {
            let guard = shared
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.as_ref().and_then(|(shared_revision, matcher)| {
                (*shared_revision == revision).then(|| Arc::clone(matcher))
            })
        };
        let mut after_id = 0_i64;
        loop {
            let entries = db.blacklists_after_id(after_id, db::BLACKLIST_SCAN_BATCH_ROWS);
            let Some(last) = entries.last() else {
                break;
            };
            after_id = last.id;
            let count = entries.len();
            if preview.len() < 500 {
                let needed = 500 - preview.len();
                preview.extend(entries.iter().take(needed).cloned());
            }
            for entry in entries {
                let stat = match feed_stats.get_mut(&entry.source) {
                    Some(stat) => stat,
                    None => feed_stats.entry(entry.source.clone()).or_default(),
                };
                stat.0 += 1;
                if entry.enabled {
                    stat.1 += 1;
                    // Kernel-attributed hits report the canonical enforcement
                    // value, so index enabled numeric rows by that form rather
                    // than the stored text.
                    if let Some(key) = security::threat_indicator_key(&entry.kind, &entry.value) {
                        let indicator = threat_indicator_sources
                            .entry((entry.kind.clone(), key))
                            .or_default();
                        indicator.row_ids.push(entry.id);
                        let interned =
                            if let Some(existing) = threat_source_interner.get(&entry.source) {
                                Arc::clone(existing)
                            } else {
                                let interned: Arc<str> = Arc::from(entry.source.as_str());
                                threat_source_interner
                                    .insert(entry.source.clone(), Arc::clone(&interned));
                                interned
                            };
                        if !indicator
                            .sources
                            .iter()
                            .any(|source| &**source == entry.source.as_str())
                        {
                            indicator.sources.push(interned);
                        }
                    }
                }
                stat.2 += entry.usage_count;
                stat.3 = stat.3.max(entry.last_used);
                if shared_current.is_none() {
                    matcher.add_entry(entry);
                }
            }
            if count < db::BLACKLIST_SCAN_BATCH_ROWS {
                break;
            }
        }
        if db.blacklist_revision() != revision || seed_in_progress.load(Ordering::Relaxed) {
            continue;
        }
        let (matcher, newly_compiled) = if let Some(matcher) = shared_current {
            (matcher, false)
        } else {
            (Arc::new(matcher.finish()), true)
        };
        if db.blacklist_revision() != revision || seed_in_progress.load(Ordering::Relaxed) {
            continue;
        }
        if newly_compiled {
            let mut guard = shared
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let replace = guard
                .as_ref()
                .is_none_or(|(shared_revision, _)| *shared_revision <= revision);
            if replace {
                *guard = Some((revision, Arc::clone(&matcher)));
            }
        }
        return BlacklistSnapshot {
            revision,
            preview,
            matcher,
            feed_stats: feed_stats
                .into_iter()
                .map(|(source, (total, enabled, matches, last_used))| {
                    (source, total, enabled, matches, last_used)
                })
                .collect(),
            threat_indicator_sources,
        };
    }
}

pub(crate) fn start_catalog_load_worker() -> Receiver<crate::catalog::Catalog> {
    let (result_tx, result_rx) = bounded::<crate::catalog::Catalog>(1);
    spawn_named("snm-catalog", move || {
        let _ = result_tx.send(crate::catalog::Catalog::load());
    });
    result_rx
}

pub(crate) fn refresh_firewall_catalog_services(
    app: &AppWindow,
    catalog: &crate::catalog::Catalog,
    catalog_services: &RefCell<Vec<crate::catalog::CatalogServiceEntry>>,
) {
    let entries = catalog.service_entries_with_domains();
    catalog_services.replace(entries);
    let borrowed = catalog_services.borrow();
    firewall_ui::set_firewall_catalog_service_choices(app, borrowed.as_slice());
}

pub(crate) fn start_blacklist_snapshot_worker(
    db: Arc<Db>,
    shared: scorecard::SharedBlacklistMatcher,
    seed_in_progress: Arc<AtomicBool>,
) -> (Sender<u64>, Receiver<BlacklistSnapshot>) {
    let (request_tx, request_rx) = bounded::<u64>(8);
    let (result_tx, result_rx) = bounded::<BlacklistSnapshot>(2);
    spawn_named("snm-blacklist", move || {
        while request_rx.recv().is_ok() {
            while request_rx.try_recv().is_ok() {}
            let snapshot = compile_blacklist_snapshot(&db, &shared, &seed_in_progress);
            if result_tx.send(snapshot).is_err() {
                break;
            }
        }
    });
    (request_tx, result_rx)
}
