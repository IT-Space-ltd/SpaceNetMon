use crate::protocol::{ERROR_MODEL_CORRUPT, ERROR_MODEL_MISSING};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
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
pub struct ExpectedModelFile {
    pub name: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelIntegrity {
    pub schema_version: u32,
    pub package_version: String,
    pub model_revision: String,
    pub quantization: String,
    pub prompt_version: String,
    pub files: Vec<ExpectedModelFile>,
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

fn hex_lower(bytes: impl AsRef<[u8]>) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.as_ref().len() * 2);
    for byte in bytes.as_ref() {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn sha256_file(path: &Path) -> Result<String, ModelLoadError> {
    use std::io::Read;
    let mut file = fs::File::open(path).map_err(|error| missing_file(path, error))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| missing_file(path, error))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex_lower(hasher.finalize()))
}

fn inspect_gguf(model_path: &Path, gguf_len: u64) -> Result<(), ModelLoadError> {
    use std::io::Read;
    let mut file = fs::File::open(model_path).map_err(|error| {
        ModelLoadError::Missing(format!(
            "model file {} cannot be opened read-only: {error}",
            model_path.display()
        ))
    })?;
    let mut magic = [0_u8; 4];
    file.read_exact(&mut magic).map_err(|error| {
        ModelLoadError::Corrupt(format!("model.gguf header cannot be read: {error}"))
    })?;
    if &magic != b"GGUF" {
        return Err(ModelLoadError::Corrupt(
            "model.gguf does not start with the GGUF magic bytes".to_string(),
        ));
    }
    if gguf_len < 4 {
        return Err(ModelLoadError::Corrupt(
            "model.gguf is smaller than its magic header".to_string(),
        ));
    }
    Ok(())
}

fn inspect_package_paths(
    model_dir: &Path,
) -> Result<(PathBuf, PathBuf, PathBuf, u64), ModelLoadError> {
    match fs::symlink_metadata(model_dir) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(ModelLoadError::Corrupt(format!(
                "model package folder {} must be a real directory, not a symlink",
                model_dir.display()
            )));
        }
        Ok(metadata) if !metadata.is_dir() => {
            return Err(ModelLoadError::Missing(format!(
                "model package path {} is not a directory",
                model_dir.display()
            )));
        }
        Ok(_) => {}
        Err(error) => {
            return Err(ModelLoadError::Missing(format!(
                "model package folder {} is missing or cannot be inspected: {error}",
                model_dir.display()
            )));
        }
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
    Ok((model_path, tokenizer_path, config_path, metadata.len()))
}

/// Perform the structural preflight used by protocol/process fixture tests and
/// by the helper binary itself. This proves that the three direct runtime files
/// exist, stay inside the package directory, are nonempty, and that
/// `model.gguf` starts with GGUF magic. Full tokenizer, config, and tensor
/// parsing happens inside the helper process.
pub fn inspect_model_package(model_dir: &Path) -> Result<ModelPackage, ModelLoadError> {
    let (model_path, tokenizer_path, config_path, gguf_len) = inspect_package_paths(model_dir)?;
    inspect_gguf(&model_path, gguf_len)?;
    Ok(ModelPackage {
        model_path,
        tokenizer_path,
        config_path,
        gguf_len,
    })
}

#[derive(Deserialize)]
struct PackagedManifest {
    schema_version: u32,
    package_version: String,
    prompt_version: String,
    model: PackagedManifestModel,
    quantization: PackagedManifestQuantization,
    files: Vec<PackagedManifestFile>,
}

#[derive(Deserialize)]
struct PackagedManifestModel {
    revision: String,
}

#[derive(Deserialize)]
struct PackagedManifestQuantization {
    #[serde(rename = "type")]
    quantization_type: String,
}

#[derive(Deserialize)]
struct PackagedManifestFile {
    name: String,
    size_bytes: u64,
    sha256: String,
}

fn validate_integrity_contract(integrity: &ModelIntegrity) -> Result<(), ModelLoadError> {
    if integrity.files.len() < 4 {
        return Err(ModelLoadError::Corrupt(
            "model integrity contract lists fewer than four files".to_string(),
        ));
    }
    let mut names = BTreeSet::new();
    for file in &integrity.files {
        if file.name.is_empty()
            || file.name.contains('/')
            || file.name.contains('\\')
            || file.name == "."
            || file.name == ".."
        {
            return Err(ModelLoadError::Corrupt(format!(
                "model integrity contract has unsafe file name {:?}",
                file.name
            )));
        }
        if file.size_bytes == 0 || file.sha256.len() != 64 {
            return Err(ModelLoadError::Corrupt(format!(
                "model integrity contract for {} is incomplete",
                file.name
            )));
        }
        if !names.insert(file.name.as_str()) {
            return Err(ModelLoadError::Corrupt(format!(
                "model integrity contract repeats {}",
                file.name
            )));
        }
    }
    if !names.contains("manifest.json") {
        return Err(ModelLoadError::Corrupt(
            "model integrity contract does not include manifest.json".to_string(),
        ));
    }
    for required in [
        "model.gguf",
        "tokenizer.json",
        "config.json",
        "MODEL-NOTICE.txt",
    ] {
        if !names.contains(required) {
            return Err(ModelLoadError::Corrupt(format!(
                "model integrity contract does not include {required}"
            )));
        }
    }
    Ok(())
}

fn validate_manifest(
    manifest_bytes: &[u8],
    integrity: &ModelIntegrity,
) -> Result<(), ModelLoadError> {
    let manifest: PackagedManifest = serde_json::from_slice(manifest_bytes).map_err(|error| {
        ModelLoadError::Corrupt(format!("manifest.json is not valid package JSON: {error}"))
    })?;
    if manifest.schema_version != integrity.schema_version
        || manifest.package_version != integrity.package_version
        || manifest.prompt_version != integrity.prompt_version
        || manifest.model.revision != integrity.model_revision
        || manifest.quantization.quantization_type != integrity.quantization
    {
        return Err(ModelLoadError::Corrupt(
            "manifest.json package version, model revision, quantization, or prompt version does not match this build"
                .to_string(),
        ));
    }

    let expected_entries = integrity
        .files
        .iter()
        .filter(|file| file.name != "manifest.json")
        .map(|file| (file.name.as_str(), file))
        .collect::<BTreeMap<_, _>>();
    if manifest.files.len() != expected_entries.len() {
        return Err(ModelLoadError::Corrupt(format!(
            "manifest.json lists {} payload files but this build expects {}",
            manifest.files.len(),
            expected_entries.len()
        )));
    }
    let mut seen = BTreeSet::new();
    for file in &manifest.files {
        if !seen.insert(file.name.as_str()) {
            return Err(ModelLoadError::Corrupt(format!(
                "manifest.json repeats {}",
                file.name
            )));
        }
        let Some(expected) = expected_entries.get(file.name.as_str()) else {
            return Err(ModelLoadError::Corrupt(format!(
                "manifest.json lists unexpected file {}",
                file.name
            )));
        };
        if file.size_bytes != expected.size_bytes || file.sha256 != expected.sha256 {
            return Err(ModelLoadError::Corrupt(format!(
                "manifest.json size or SHA-256 for {} does not match this build",
                file.name
            )));
        }
    }
    for name in expected_entries.keys() {
        if !seen.contains(name) {
            return Err(ModelLoadError::Corrupt(format!(
                "manifest.json omits required file {name}"
            )));
        }
    }
    Ok(())
}

/// Inspect the package and enforce the exact AI12 hash/manifest contract. This
/// is intentionally heavier than structural preflight because AI-60 requires a
/// hash failure at any model start to make the package unavailable rather than
/// letting the inference loader interpret corrupt bytes.
pub fn inspect_model_package_with_integrity(
    model_dir: &Path,
    integrity: &ModelIntegrity,
) -> Result<ModelPackage, ModelLoadError> {
    validate_integrity_contract(integrity)?;
    let (model_path, tokenizer_path, config_path, gguf_len) = inspect_package_paths(model_dir)?;
    let canonical_dir = fs::canonicalize(model_dir).map_err(|error| {
        ModelLoadError::Missing(format!(
            "model package folder {} cannot be resolved read-only: {error}",
            model_dir.display()
        ))
    })?;
    let expected_names = integrity
        .files
        .iter()
        .map(|file| file.name.as_str())
        .collect::<BTreeSet<_>>();
    let mut actual_names = BTreeSet::new();
    for entry in fs::read_dir(&canonical_dir).map_err(|error| {
        ModelLoadError::Missing(format!(
            "model package folder {} cannot be listed read-only: {error}",
            model_dir.display()
        ))
    })? {
        let entry = entry.map_err(|error| {
            ModelLoadError::Missing(format!(
                "model package folder {} cannot be listed read-only: {error}",
                model_dir.display()
            ))
        })?;
        let name = entry.file_name().into_string().map_err(|_| {
            ModelLoadError::Corrupt("model package contains a non-UTF-8 file name".to_string())
        })?;
        actual_names.insert(name);
    }
    if actual_names.len() != expected_names.len()
        || !actual_names
            .iter()
            .all(|name| expected_names.contains(name.as_str()))
    {
        return Err(ModelLoadError::Corrupt(
            "model package folder does not contain exactly the published file set".to_string(),
        ));
    }

    for expected in &integrity.files {
        let path = canonical_direct_file(&canonical_dir, model_dir, &expected.name)?;
        let metadata = fs::metadata(&path).map_err(|error| missing_file(&path, error))?;
        if metadata.len() != expected.size_bytes {
            return Err(ModelLoadError::Corrupt(format!(
                "{} has {} bytes but the compiled package contract expects {} bytes",
                expected.name,
                metadata.len(),
                expected.size_bytes
            )));
        }
        let digest = sha256_file(&path)?;
        if digest != expected.sha256 {
            return Err(ModelLoadError::Corrupt(format!(
                "{} SHA-256 does not match the compiled package contract",
                expected.name
            )));
        }
    }

    let manifest_path = canonical_direct_file(&canonical_dir, model_dir, "manifest.json")?;
    let manifest_bytes =
        fs::read(&manifest_path).map_err(|error| missing_file(&manifest_path, error))?;
    validate_manifest(&manifest_bytes, integrity)?;
    inspect_gguf(&model_path, gguf_len)?;
    Ok(ModelPackage {
        model_path,
        tokenizer_path,
        config_path,
        gguf_len,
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

    fn fixture_integrity(payloads: &BTreeMap<&'static str, Vec<u8>>) -> (ModelIntegrity, String) {
        let files = payloads
            .iter()
            .filter(|(name, _)| **name != "manifest.json")
            .map(|(name, bytes)| {
                format!(
                    r#"{{"name":"{name}","sha256":"{}","size_bytes":{}}}"#,
                    hex_lower(Sha256::digest(bytes)),
                    bytes.len()
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let manifest = format!(
            r#"{{"schema_version":1,"package_version":"test-v1","prompt_version":"plain-v1","model":{{"revision":"test-revision"}},"quantization":{{"type":"q6k"}},"files":[{files}]}}"#
        );
        let manifest_bytes = manifest.as_bytes().to_vec();
        let mut all_files = payloads
            .iter()
            .map(|(name, bytes)| ExpectedModelFile {
                name: (*name).to_string(),
                size_bytes: bytes.len() as u64,
                sha256: hex_lower(Sha256::digest(bytes)),
            })
            .collect::<Vec<_>>();
        all_files.push(ExpectedModelFile {
            name: "manifest.json".to_string(),
            size_bytes: manifest_bytes.len() as u64,
            sha256: hex_lower(Sha256::digest(&manifest_bytes)),
        });
        (
            ModelIntegrity {
                schema_version: 1,
                package_version: "test-v1".to_string(),
                model_revision: "test-revision".to_string(),
                quantization: "q6k".to_string(),
                prompt_version: "plain-v1".to_string(),
                files: all_files,
            },
            manifest,
        )
    }

    fn write_exact_fixture(dir: &Path) -> ModelIntegrity {
        let payloads = BTreeMap::from([
            ("MODEL-NOTICE.txt", b"notice".to_vec()),
            ("config.json", br#"{" architectures":["T5"]}"#.to_vec()),
            ("model.gguf", b"GGUFsmall-fixture".to_vec()),
            ("tokenizer.json", br#"{"version":"fixture"}"#.to_vec()),
        ]);
        let (integrity, manifest) = fixture_integrity(&payloads);
        for (name, bytes) in &payloads {
            write_file(dir, name, bytes);
        }
        write_file(dir, "manifest.json", manifest.as_bytes());
        integrity
    }

    #[test]
    fn exact_integrity_preflight_accepts_valid_manifest_and_hashes() {
        let temp = TempDir::new("exact-valid");
        let package = temp.0.join("package");
        fs::create_dir_all(&package).expect("package directory is created");
        let integrity = write_exact_fixture(&package);
        let inspected = inspect_model_package_with_integrity(&package, &integrity)
            .expect("exact fixture passes");
        assert!(inspected.model_path.ends_with("model.gguf"));
    }

    #[test]
    fn exact_integrity_preflight_rejects_hash_size_and_manifest_damage() {
        let temp = TempDir::new("exact-corrupt");
        let package = temp.0.join("package");
        fs::create_dir_all(&package).expect("package directory is created");
        let integrity = write_exact_fixture(&package);
        fs::write(package.join("tokenizer.json"), b"corrupted").expect("tokenizer is corrupted");
        assert!(matches!(
            inspect_model_package_with_integrity(&package, &integrity),
            Err(ModelLoadError::Corrupt(_))
        ));

        fs::remove_file(package.join("tokenizer.json")).expect("corrupt tokenizer is removed");
        let integrity = write_exact_fixture(&package);
        fs::write(package.join("manifest.json"), b"{}").expect("manifest is corrupted");
        assert!(matches!(
            inspect_model_package_with_integrity(&package, &integrity),
            Err(ModelLoadError::Corrupt(_))
        ));

        let integrity = write_exact_fixture(&package);
        fs::write(package.join("extra.txt"), b"extra").expect("extra file is written");
        assert!(matches!(
            inspect_model_package_with_integrity(&package, &integrity),
            Err(ModelLoadError::Corrupt(_))
        ));
        fs::remove_file(package.join("extra.txt")).expect("extra file is removed");

        fs::remove_file(package.join("manifest.json")).expect("manifest is removed");
        assert!(matches!(
            inspect_model_package_with_integrity(&package, &integrity),
            Err(ModelLoadError::Missing(_)) | Err(ModelLoadError::Corrupt(_))
        ));
    }
}
