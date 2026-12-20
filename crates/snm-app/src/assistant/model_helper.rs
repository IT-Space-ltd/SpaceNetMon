use crate::db::Db;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

pub const MODEL_PACKAGE_VERSION: &str = "v1";
pub const MODEL_PACKAGE_DIR_NAME: &str = "flan-t5-small-v1";

static WINDOW_MINIMIZED: AtomicBool = AtomicBool::new(false);

/// The Assistant model folder lives below the same data root as the app
/// database. This function creates no directory and downloads nothing itself;
/// it is the stable location contract shared by lifecycle preflight and the
/// explicit user-initiated package download/removal implementation.
pub fn default_model_dir() -> PathBuf {
    crate::assistant::model_package::embedded_contract()
        .map(|contract| {
            crate::assistant::model_package::package_dir(
                &crate::assistant::model_package::default_models_root(),
                contract,
            )
        })
        .unwrap_or_else(|_| {
            crate::assistant::model_package::default_models_root().join(MODEL_PACKAGE_DIR_NAME)
        })
}

#[cfg(feature = "assistant-engine")]
mod enabled {
    use super::{Db, WINDOW_MINIMIZED};
    use snm_ai::client::{
        AssistantHelperClient, HelperClientConfig, helper_binary_near_current_exe,
    };
    use std::sync::atomic::Ordering;
    use std::sync::{LazyLock, Mutex};

    static HELPER: LazyLock<Mutex<Option<AssistantHelperClient>>> =
        LazyLock::new(|| Mutex::new(None));

    pub fn config_from_settings(db: &Db) -> Result<HelperClientConfig, String> {
        let helper_path = helper_binary_near_current_exe().map_err(|error| {
            format!("could not resolve the Assistant helper beside this executable: {error}")
        })?;
        if !helper_path.is_file() {
            return Err(snm_ai::client::missing_helper_message(&helper_path));
        }
        let contract = crate::assistant::model_package::embedded_contract()
            .map_err(|error| format!("embedded model download contract is invalid: {error}"))?;
        Ok(HelperClientConfig::for_current_build(
            helper_path,
            super::default_model_dir(),
            crate::assistant::settings::model_threads(db),
            std::time::Duration::from_secs(crate::assistant::settings::idle_unload_seconds(db)),
        )
        .with_model_integrity(crate::assistant::model_package::helper_integrity(contract)))
    }

    /// Refresh the one process-wide helper client configuration. The client is
    /// only a lifecycle object at this point: it does not spawn the helper until
    /// a future masked rewrite request, and it never performs a network request.
    pub fn configure_from_settings(db: &Db) -> Result<bool, String> {
        if !crate::assistant::settings::model_enabled(db) {
            shutdown();
            return Ok(false);
        }
        let config = config_from_settings(db)?;
        let mut guard = HELPER
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let recreate = guard
            .as_ref()
            .is_none_or(|client| client.config() != &config);
        if recreate {
            *guard = None;
            let mut client =
                AssistantHelperClient::new(config).map_err(|error| error.to_string())?;
            client.set_minimized(WINDOW_MINIMIZED.load(Ordering::Relaxed));
            *guard = Some(client);
        }
        Ok(true)
    }

    pub fn set_window_minimized(minimized: bool) {
        // The UI only publishes a cheap atomic transition here. Taking the
        // helper mutex on every visibility tick — or while a rewrite is in
        // progress — could itself stall the GUI, defeating the containment
        // boundary. New rewrite attempts copy this value inside the worker;
        // already-started work is deliberately allowed to finish.
        WINDOW_MINIMIZED.store(minimized, Ordering::Relaxed);
    }

    pub fn shutdown() {
        if let Some(mut client) = HELPER
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            client.stop();
        }
    }

    /// Reserved for the AI13 masked rewrite path. There is deliberately no
    /// production caller because feeding unmasked finding text to the helper
    /// would violate the privacy boundary.
    #[allow(dead_code)]
    pub fn rewrite_masked(
        db: &Db,
        masked_text: String,
        prompt_version: String,
    ) -> Result<snm_ai::client::RewriteSuccess, String> {
        if !configure_from_settings(db)? {
            return Err("the optional Assistant model is disabled".to_string());
        }
        let mut guard = HELPER
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let client = guard
            .as_mut()
            .ok_or_else(|| "Assistant helper client is not configured".to_string())?;
        client.set_minimized(WINDOW_MINIMIZED.load(Ordering::Relaxed));
        let result = client.rewrite(masked_text, prompt_version);
        let automatic_disable = client.automatic_disable_recommended();
        drop(guard);
        if automatic_disable {
            let cause = match &result {
                Err(error) => error.to_string(),
                Ok(_) => "Assistant helper failure threshold reached.".to_string(),
            };
            crate::assistant::settings::set_model_enabled(db, false);
            shutdown();
            return Err(format!(
                "{cause} The optional model was switched off after three consecutive helper failures; turn it back on only after the cause is fixed."
            ));
        }
        result.map_err(|error| error.to_string())
    }

    pub fn helper_file_status() -> String {
        match helper_binary_near_current_exe() {
            Ok(path) if path.is_file() => {
                format!(
                    "helper installed beside the application at {}",
                    path.display()
                )
            }
            Ok(path) => format!(
                "helper binary is missing beside the application at {}; reinstall the same build",
                path.display()
            ),
            Err(error) => format!("helper path could not be resolved: {error}"),
        }
    }

    pub fn isolation_status() -> &'static str {
        snm_ai::isolation::platform_isolation_explanation()
    }
}

#[cfg(not(feature = "assistant-engine"))]
mod disabled {
    use super::Db;

    pub fn configure_from_settings(_db: &Db) -> Result<bool, String> {
        Ok(false)
    }

    pub fn set_window_minimized(_minimized: bool) {}

    pub fn shutdown() {}

    pub fn helper_file_status() -> String {
        "assistant-engine Cargo feature is disabled; helper client integration was not compiled"
            .to_string()
    }

    pub fn isolation_status() -> &'static str {
        "assistant-engine Cargo feature is disabled"
    }
}

#[cfg(not(feature = "assistant-engine"))]
pub use disabled::{
    configure_from_settings, helper_file_status, isolation_status, set_window_minimized, shutdown,
};
#[cfg(feature = "assistant-engine")]
pub use enabled::{
    configure_from_settings, helper_file_status, isolation_status, set_window_minimized, shutdown,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_dir_stays_inside_application_data_root() {
        let dir = default_model_dir();
        assert!(dir.ends_with(PathBuf::from("models").join(MODEL_PACKAGE_DIR_NAME)));
        assert_eq!(MODEL_PACKAGE_VERSION, "v1");
    }

    #[test]
    fn settings_configuration_is_explicit() {
        let db = crate::db::Db::open_in_memory().expect("in-memory database opens");
        crate::assistant::settings::set_model_enabled(&db, false);
        assert!(!configure_from_settings(&db).expect("disabled config succeeds"));
    }
}
