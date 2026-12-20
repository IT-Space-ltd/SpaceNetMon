use crate::protocol::{ERROR_MODEL_CORRUPT, ERROR_MODEL_MISSING};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelPackage {
    pub model_path: PathBuf,
    pub tokenizer_path: PathBuf,
    pub config_path: PathBuf,
    pub gguf_len: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModelLoadError {
    Missing(String),
    Corrupt(String),
}

impl ModelLoadError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing(_) => ERROR_MODEL_MISSING,
            Self::Corrupt(_) => ERROR_MODEL_CORRUPT,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Missing(message) | Self::Corrupt(message) => message,
        }
    }
}

fn missing_file(path: &Path, error: impl std::fmt::Display) -> ModelLoadError {
    ModelLoadError::Missing(format!(
        "model package file {} is missing or unreadable: {error}",
        path.display()
    ))
}

fn canonical_direct_file(
    canonical_dir: &Path,
    model_dir: &Path,
    file_name: &str,
) -> Result<PathBuf, ModelLoadError> {
    let path = model_dir.join(file_name);
    let canonical = fs::canonicalize(&path).map_err(|error| missing_file(&path, error))?;
    if canonical.parent() != Some(canonical_dir) {
        return Err(ModelLoadError::Corrupt(format!(
            "{file_name} resolves outside the model package folder"
        )));
    }
    let metadata = fs::metadata(&canonical).map_err(|error| missing_file(&path, error))?;
    if !metadata.is_file() {
        return Err(ModelLoadError::Missing(format!(
            "model package path {} is not a regular file",
            path.display()
        )));
    }
    if metadata.len() == 0 {
        return Err(ModelLoadError::Corrupt(format!("{file_name} is empty")));
    }
    Ok(canonical)
}

/// Perform the structural preflight that is safe before process spawn. This is
/// deliberately not the AI12 signed/hash manifest contract: it only proves that
/// the three direct package files exist, stay inside the package directory,
/// are nonempty, and that `model.gguf` starts with GGUF magic. Full tokenizer,
/// config, and tensor parsing happens inside the helper process.
pub fn inspect_model_package(model_dir: &Path) -> Result<ModelPackage, ModelLoadError> {
    if !model_dir.is_dir() {
        return Err(ModelLoadError::Missing(format!(
            "model package folder {} is missing",
            model_dir.display()
        )));
    }
    let canonical_dir = fs::canonicalize(model_dir).map_err(|error| {
        ModelLoadError::Missing(format!(
            "model package folder {} cannot be resolved read-only: {error}",
            model_dir.display()
        ))
    })?;
    let model_path = canonical_direct_file(&canonical_dir, model_dir, "model.gguf")?;
    let tokenizer_path = canonical_direct_file(&canonical_dir, model_dir, "tokenizer.json")?;
    let config_path = canonical_direct_file(&canonical_dir, model_dir, "config.json")?;

    let metadata = fs::metadata(&model_path).map_err(|error| missing_file(&model_path, error))?;
    let mut file = fs::File::open(&model_path).map_err(|error| {
        ModelLoadError::Missing(format!(
            "model file {} cannot be opened read-only: {error}",
            model_path.display()
        ))
    })?;
    use std::io::Read;
    let mut magic = [0_u8; 4];
    file.read_exact(&mut magic).map_err(|error| {
        ModelLoadError::Corrupt(format!("model.gguf header cannot be read: {error}"))
    })?;
    if &magic != b"GGUF" {
        return Err(ModelLoadError::Corrupt(
            "model.gguf does not start with the GGUF magic bytes".to_string(),
        ));
    }
    Ok(ModelPackage {
        model_path,
        tokenizer_path,
        config_path,
        gguf_len: metadata.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let unique = format!(
                "snm-ai-model-test-{}-{}-{name}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .expect("time")
                    .as_nanos()
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("temporary directory is created");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_file(dir: &Path, name: &str, contents: &[u8]) {
        fs::write(dir.join(name), contents).expect("fixture file is written");
    }

    #[test]
    fn structural_preflight_requires_three_nonempty_package_files() {
        let temp = TempDir::new("files");
        assert!(matches!(
            inspect_model_package(&temp.0),
            Err(ModelLoadError::Missing(_))
        ));
        write_file(&temp.0, "model.gguf", b"GGUFcontent");
        write_file(&temp.0, "tokenizer.json", b"{}");
        write_file(&temp.0, "config.json", b"{}");
        let package = inspect_model_package(&temp.0).expect("complete structural package passes");
        assert_eq!(package.gguf_len, 11);
        assert!(package.model_path.ends_with("model.gguf"));
        assert!(package.tokenizer_path.ends_with("tokenizer.json"));
        assert!(package.config_path.ends_with("config.json"));

        fs::write(temp.0.join("tokenizer.json"), b"").expect("tokenizer is emptied");
        assert!(matches!(
            inspect_model_package(&temp.0),
            Err(ModelLoadError::Corrupt(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn auxiliary_symlink_escape_is_rejected() {
        let temp = TempDir::new("aux-symlink");
        let package = temp.0.join("package");
        fs::create_dir_all(&package).expect("package directory is created");
        write_file(&package, "model.gguf", b"GGUFcontent");
        write_file(&package, "config.json", b"{}");
        write_file(&temp.0, "outside.json", b"{}");
        std::os::unix::fs::symlink(temp.0.join("outside.json"), package.join("tokenizer.json"))
            .expect("tokenizer symlink is created");
        assert!(matches!(
            inspect_model_package(&package),
            Err(ModelLoadError::Corrupt(_))
        ));
    }
}
