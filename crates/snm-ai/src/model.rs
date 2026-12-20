use crate::protocol::{ERROR_MODEL_CORRUPT, ERROR_MODEL_MISSING};
use std::fs;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelPlaceholder {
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

/// AI10 deliberately performs only structural placeholder validation. AI11 is
/// the row that may parse GGUF and load tensors; AI12 owns the hash/manifest
/// package contract. Treating a nonempty GGUF-looking file as inference-ready
/// here would be false, so successful inspection still leads to an explicit
/// engine-unavailable rewrite error.
pub fn inspect_model_placeholder(model_dir: &Path) -> Result<ModelPlaceholder, ModelLoadError> {
    if !model_dir.is_dir() {
        return Err(ModelLoadError::Missing(format!(
            "model package folder {} is missing",
            model_dir.display()
        )));
    }
    let model_path = model_dir.join("model.gguf");
    let canonical_dir = fs::canonicalize(model_dir).map_err(|error| {
        ModelLoadError::Missing(format!(
            "model package folder {} cannot be resolved read-only: {error}",
            model_dir.display()
        ))
    })?;
    let canonical_model = fs::canonicalize(&model_path).map_err(|error| {
        ModelLoadError::Missing(format!(
            "model file {} is missing or unreadable: {error}",
            model_path.display()
        ))
    })?;
    if canonical_model.parent() != Some(canonical_dir.as_path()) {
        return Err(ModelLoadError::Corrupt(
            "model.gguf resolves outside the model package folder".to_string(),
        ));
    }
    let metadata = fs::metadata(&canonical_model).map_err(|error| {
        ModelLoadError::Missing(format!(
            "model file {} is missing or unreadable: {error}",
            model_path.display()
        ))
    })?;
    if !metadata.is_file() {
        return Err(ModelLoadError::Missing(format!(
            "model path {} is not a regular file",
            model_path.display()
        )));
    }
    if metadata.len() == 0 {
        return Err(ModelLoadError::Corrupt("model.gguf is empty".to_string()));
    }
    let mut file = fs::File::open(&canonical_model).map_err(|error| {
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
    Ok(ModelPlaceholder {
        gguf_len: metadata.len(),
    })
}
