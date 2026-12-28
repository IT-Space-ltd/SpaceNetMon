use crate::*;

/// Move one worker message into the UI drain channel and wake the Slint event
/// loop. This keeps channel delivery event-driven; the slow housekeeping timer
/// is not responsible for noticing fresh worker results.
pub(crate) fn start_ui_event_forwarder<T>(
    source: crossbeam_channel::Receiver<T>,
    events: crossbeam_channel::Sender<T>,
    app: slint::Weak<AppWindow>,
) where
    T: Send + 'static,
{
    std::thread::Builder::new()
        .name("snm-ui-forward".into())
        .spawn(move || {
            while let Ok(message) = source.recv() {
                if events.send(message).is_err() {
                    break;
                }
                let app = app.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = app.upgrade() {
                        app.set_ui_wakeup_counter(app.get_ui_wakeup_counter().wrapping_add(1));
                    }
                });
            }
        })
        .expect("cannot start UI forwarding worker thread");
}

pub(crate) fn start_identity_worker(
    requests: crossbeam_channel::Receiver<IdentityResolutionRequest>,
    results: crossbeam_channel::Sender<IdentityResolutionResult>,
) {
    std::thread::Builder::new()
        .name("snm-identity".into())
        .spawn(move || {
            while let Ok(request) = requests.recv() {
                let identity =
                    crate::identify::collect_identity(request.pid, &request.app_name, &request.exe);
                if results
                    .send(IdentityResolutionResult {
                        key: request.key,
                        identity,
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .expect("cannot start identity worker thread");
}

pub(crate) fn icon_preferences_from_db(db: &Db) -> icons::IconPreferences {
    icons::IconPreferences {
        prefer_builtin: db.get_setting("prefer_builtin_icons", "0") == "1",
        show_brand_logos: db.get_setting("show_brand_logos", "1") != "0",
    }
}

pub(crate) fn print_icon_report() {
    let index_ready = icons::prepare_icon_index_blocking(Duration::from_secs(15));
    let mut cache = IconCache::default();
    let process_kind = sysinfo::ProcessRefreshKind::nothing()
        .with_exe(sysinfo::UpdateKind::OnlyIfNotSet)
        .with_cmd(sysinfo::UpdateKind::OnlyIfNotSet);
    let mut system = sysinfo::System::new().expect("sysinfo system initialization failed");
    system.refresh_processes_specifics(sysinfo::ProcessesToUpdate::All, true, process_kind);
    let catalog = catalog::Catalog::load();
    let mut hint_cache = HashMap::<(String, String), (Option<String>, Option<String>)>::new();
    let mut seen = HashSet::new();
    for (pid, process) in system.processes() {
        let app = process.name().to_string_lossy().into_owned();
        let exe = process
            .exe()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        if seen.insert((app.clone(), exe.clone())) {
            let hint_key = (app.to_lowercase(), exe.clone());
            let (catalog_icon, category) = hint_cache
                .entry(hint_key)
                .or_insert_with(|| {
                    catalog
                        .lookup_process(&app, &exe)
                        .map(|found| {
                            (
                                Some(found.icon).filter(|icon| !icon.trim().is_empty()),
                                Some(found.category).filter(|category| !category.trim().is_empty()),
                            )
                        })
                        .unwrap_or((None, None))
                })
                .clone();
            let hints = icons::IconLookupHints {
                catalog_icon,
                category,
                service_name: None,
                preferences: icons::IconPreferences::default(),
            };
            let _ = cache.icon_for_process_with_hints(&app, &exe, pid.as_u32(), &hints);
        }
    }
    print!("{}", icons::format_icon_coverage_report(&cache.coverage()));
    println!("Platform icon index ready: {index_ready}");
    println!(
        "Icon runtime inputs: embedded offline pack and local platform icon files only; no network access"
    );
}
