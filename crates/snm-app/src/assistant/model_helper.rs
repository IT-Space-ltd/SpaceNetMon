use crate::db::Db;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

pub const MODEL_PACKAGE_VERSION: &str = "v1";
pub const MODEL_PACKAGE_DIR_NAME: &str = "flan-t5-small-v1";

static WINDOW_MINIMIZED: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelperRewriteError {
    message: String,
    input_rejected: bool,
}

impl HelperRewriteError {
    pub fn new(message: String, input_rejected: bool) -> Self {
        Self {
            message,
            input_rejected,
        }
    }

    pub fn input_rejected(&self) -> bool {
        self.input_rejected
    }
}

impl std::fmt::Display for HelperRewriteError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for HelperRewriteError {}

impl From<String> for HelperRewriteError {
    fn from(message: String) -> Self {
        Self::new(message, false)
    }
}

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
    use super::{Db, HelperRewriteError, WINDOW_MINIMIZED};
    use snm_ai::client::{
        AssistantHelperClient, HelperClientConfig, HelperClientError,
        helper_binary_near_current_exe,
    };
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, LazyLock, Mutex};

    static HELPER: LazyLock<Mutex<Option<Arc<Mutex<AssistantHelperClient>>>>> =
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
    /// the worker-only masked rewrite path requests output, and it never performs
    /// a network request.
    pub fn configure_from_settings(db: &Db) -> Result<bool, String> {
        if !crate::assistant::settings::model_enabled(db) {
            shutdown();
            return Ok(false);
        }
        let config = config_from_settings(db)?;
        let mut guard = HELPER
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let recreate = guard.as_ref().is_none_or(|client| {
            match client.try_lock() {
                Ok(running) => running.config() != &config,
                // A busy client belongs to an older configuration snapshot.
                // Replacing the slot is safe because the worker owns an Arc;
                // do not wait behind model latency here.
                Err(_) => true,
            }
        });
        if recreate {
            // Dropping the Arc inside this slot does not stop a helper while a
            // background rewrite still holds its own clone. The final clone's
            // Drop stops the child, so replacing settings never blocks the UI
            // behind an in-flight 15-second rewrite.
            *guard = None;
            let mut client =
                AssistantHelperClient::new(config).map_err(|error| error.to_string())?;
            client.set_minimized(WINDOW_MINIMIZED.load(Ordering::Relaxed));
            *guard = Some(Arc::new(Mutex::new(client)));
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
        if let Some(client) = HELPER
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            // If a rewrite owns the client mutex, do not wait behind it on a
            // UI/settings path. Removing the process-wide slot is enough: the
            // client Drop implementation stops the child when that final clone
            // finishes, while a quiescent helper is stopped immediately here.
            if let Ok(mut running) = client.try_lock() {
                running.stop();
            }
        }
    }

    /// Synchronous entry point used only by the background review worker. The
    /// process-wide slot lock is released before the blocking rewrite starts so
    /// Settings callbacks cannot be stuck behind model latency.
    pub fn rewrite_masked(
        db: &Db,
        masked_text: &str,
        prompt_version: &str,
    ) -> Result<String, HelperRewriteError> {
        let configured =
            configure_from_settings(db).map_err(|error| HelperRewriteError::new(error, false))?;
        if !configured {
            return Err(HelperRewriteError::new(
                "the optional Assistant model is disabled".to_string(),
                false,
            ));
        }
        let client = {
            HELPER
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_ref()
                .cloned()
        }
        .ok_or_else(|| "Assistant helper client is not configured".to_string())?;
        let (result, automatic_disable) = {
            let mut running = client
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            running.set_minimized(WINDOW_MINIMIZED.load(Ordering::Relaxed));
            let result = running.rewrite(masked_text.to_string(), prompt_version.to_string());
            let automatic_disable = running.automatic_disable_recommended();
            (result, automatic_disable)
        };
        if automatic_disable {
            let cause = match &result {
                Err(error) => error.to_string(),
                Ok(_) => "Assistant helper failure threshold reached.".to_string(),
            };
            crate::assistant::settings::set_model_enabled(db, false);
            shutdown();
            return Err(HelperRewriteError::new(
                format!(
                    "{cause} The optional model was switched off after three consecutive helper failures; turn it back on only after the cause is fixed."
                ),
                false,
            ));
        }
        let input_rejected = matches!(
            &result,
            Err(HelperClientError::HelperReported { code, .. })
                if code == snm_ai::protocol::ERROR_INPUT_REJECTED
        );
        result
            .map(|success| success.text)
            .map_err(|error| HelperRewriteError::new(error.to_string(), input_rejected))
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

    pub fn rewrite_masked(
        _db: &Db,
        _masked_text: &str,
        _prompt_version: &str,
    ) -> Result<String, super::HelperRewriteError> {
        Err(super::HelperRewriteError::new(
            "assistant-engine Cargo feature is disabled; the Assistant helper is not compiled"
                .to_string(),
            false,
        ))
    }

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
    configure_from_settings, helper_file_status, isolation_status, rewrite_masked,
    set_window_minimized, shutdown,
};
#[cfg(feature = "assistant-engine")]
pub use enabled::{
    configure_from_settings, helper_file_status, isolation_status, rewrite_masked,
    set_window_minimized, shutdown,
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
