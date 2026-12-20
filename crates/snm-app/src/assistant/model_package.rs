use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub const MODELS_JSON: &str = include_str!("../../../../models.json");
const APACHE_LICENSE_TEXT: &str = include_str!("../../../../models/APACHE-2.0.txt");
pub const GITHUB_MODEL_RELEASE_BASE: &str =
    "https://github.com/IT-Space-ltd/SpaceNetMon/releases/download/model-flan-t5-small-q6k-v1";
pub const EXPECTED_RELEASE_TAG: &str = "model-flan-t5-small-q6k-v1";
const DOWNLOAD_CHUNK_BYTES: usize = 256 * 1024;
const PROGRESS_EMIT_INTERVAL_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct ModelFileContract {
    pub name: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub url: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct ModelMetadata {
    pub copyright: String,
    pub id: String,
    pub licence: String,
    pub revision: String,
    pub upstream_url: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct QuantizationMetadata {
    pub candle_revision: String,
    pub candle_version: String,
    pub tool: String,
    #[serde(rename = "type")]
    pub quantization_type: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct ModelDownloadContract {
    pub schema_version: u32,
    pub package_version: String,
    pub directory_name: String,
    pub model: ModelMetadata,
    pub quantization: QuantizationMetadata,
    pub prompt_version: String,
    pub release_tag: String,
    pub source_url: String,
    pub download_size_bytes: u64,
    pub files: Vec<ModelFileContract>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModelPackageState {
    Missing,
    Incomplete { resumed_bytes: u64 },
    Installed { size_bytes: u64 },
    Corrupt { reason: String },
}

impl ModelPackageState {
    pub fn installed(&self) -> bool {
        matches!(self, Self::Installed { .. })
    }

    pub fn removable(&self) -> bool {
        !matches!(self, Self::Missing)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadProgress {
    pub file_name: String,
    pub file_index: usize,
    pub file_count: usize,
    pub file_bytes: u64,
    pub file_size: u64,
    pub total_bytes: u64,
    pub total_size: u64,
}

impl DownloadProgress {
    pub fn percent(&self) -> u32 {
        if self.total_size == 0 {
            return 0;
        }
        ((self.total_bytes.saturating_mul(100)) / self.total_size).min(100) as u32
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModelDownloadError {
    Cancelled,
    Failed(String),
}

impl Display for ModelDownloadError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => formatter.write_str("model download cancelled"),
            Self::Failed(error) => formatter.write_str(error),
        }
    }
}

impl Error for ModelDownloadError {}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn validate_contract_shape(contract: &ModelDownloadContract) -> Result<(), String> {
    if contract.schema_version != 1 {
        return Err(format!(
            "unsupported models.json schema version {}",
            contract.schema_version
        ));
    }
    if contract.package_version.trim().is_empty()
        || contract.directory_name.trim().is_empty()
        || contract
            .directory_name
            .bytes()
            .any(|byte| !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'))
    {
        return Err(
            "models.json has an empty or unsafe package version/directory name".to_string(),
        );
    }
    if contract.prompt_version != "plain-v1" {
        return Err(format!(
            "models.json prompt version {} is not supported by this build",
            contract.prompt_version
        ));
    }
    let required = BTreeSet::from([
        "MODEL-NOTICE.txt",
        "config.json",
        "manifest.json",
        "model.gguf",
        "tokenizer.json",
    ]);
    if contract.files.len() != required.len() {
        return Err(format!(
            "models.json must list exactly {} package files",
            required.len()
        ));
    }
    let mut seen = BTreeSet::new();
    let mut total = 0_u64;
    for file in &contract.files {
        if !required.contains(file.name.as_str()) {
            return Err(format!("models.json lists unexpected file {}", file.name));
        }
        if !seen.insert(file.name.as_str()) {
            return Err(format!("models.json repeats file {}", file.name));
        }
        if file.size_bytes == 0 || !valid_sha256(&file.sha256) {
            return Err(format!(
                "models.json has an invalid size or SHA-256 for {}",
                file.name
            ));
        }
        if file.url.trim().is_empty() {
            return Err(format!("models.json has no URL for {}", file.name));
        }
        total = total.saturating_add(file.size_bytes);
    }
    for required_name in required {
        if !seen.contains(required_name) {
            return Err(format!("models.json omits required file {required_name}"));
        }
    }
    if total != contract.download_size_bytes {
        return Err(format!(
            "models.json total size {} does not match file sum {total}",
            contract.download_size_bytes
        ));
    }
    Ok(())
}

fn validate_embedded_contract(contract: &ModelDownloadContract) -> Result<(), String> {
    validate_contract_shape(contract)?;
    if contract.release_tag != EXPECTED_RELEASE_TAG {
        return Err(format!(
            "models.json release tag {} is not the approved model tag {EXPECTED_RELEASE_TAG}",
            contract.release_tag
        ));
    }
    let expected_source =
        format!("https://github.com/IT-Space-ltd/SpaceNetMon/releases/tag/{EXPECTED_RELEASE_TAG}");
    if contract.source_url != expected_source {
        return Err("models.json source URL is not the approved GitHub model release".to_string());
    }
    for file in &contract.files {
        let expected_url = format!("{GITHUB_MODEL_RELEASE_BASE}/{}", file.name);
        if file.url != expected_url {
            return Err(format!(
                "models.json URL for {} is not the approved GitHub release asset URL",
                file.name
            ));
        }
    }
    Ok(())
}

static EMBEDDED_CONTRACT: LazyLock<Result<ModelDownloadContract, String>> = LazyLock::new(|| {
    let contract = serde_json::from_str::<ModelDownloadContract>(MODELS_JSON)
        .map_err(|error| format!("embedded models.json is invalid JSON: {error}"))?;
    validate_embedded_contract(&contract)?;
    Ok(contract)
});

pub fn embedded_contract() -> Result<&'static ModelDownloadContract, String> {
    match &*EMBEDDED_CONTRACT {
        Ok(contract) => Ok(contract),
        Err(error) => Err(error.clone()),
    }
}

#[cfg(feature = "assistant-engine")]
pub fn helper_integrity(contract: &ModelDownloadContract) -> snm_ai::model::ModelIntegrity {
    snm_ai::model::ModelIntegrity {
        schema_version: contract.schema_version,
        package_version: contract.package_version.clone(),
        model_revision: contract.model.revision.clone(),
        quantization: contract.quantization.quantization_type.clone(),
        prompt_version: contract.prompt_version.clone(),
        files: contract
            .files
            .iter()
            .map(|file| snm_ai::model::ExpectedModelFile {
                name: file.name.clone(),
                size_bytes: file.size_bytes,
                sha256: file.sha256.clone(),
            })
            .collect(),
    }
}

pub fn default_models_root() -> PathBuf {
    crate::db::db_path()
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("models")
}

pub fn package_dir(models_root: &Path, contract: &ModelDownloadContract) -> PathBuf {
    models_root.join(&contract.directory_name)
}

pub fn staging_dir(models_root: &Path, contract: &ModelDownloadContract) -> PathBuf {
    models_root.join(format!(".{}.download", contract.directory_name))
}

fn backup_dir(models_root: &Path, contract: &ModelDownloadContract) -> PathBuf {
    models_root.join(format!(".{}.backup", contract.directory_name))
}

fn grouped_bytes(bytes: u64) -> String {
    let digits = bytes.to_string();
    let mut output = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, byte) in digits.bytes().enumerate() {
        if index != 0 && (digits.len() - index) % 3 == 0 {
            output.push(',');
        }
        output.push(byte as char);
    }
    output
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

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = fs::File::open(path)
        .map_err(|error| format!("cannot open {} read-only: {error}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex_lower(hasher.finalize()))
}

fn file_entry(path: &Path) -> Result<(u64, String), String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("cannot inspect {}: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    Ok((metadata.len(), sha256_file(path)?))
}

fn verify_file(dir: &Path, file: &ModelFileContract) -> Result<(), String> {
    let path = dir.join(&file.name);
    let (size, sha256) = file_entry(&path)
        .map_err(|error| format!("{} is missing or unreadable: {error}", file.name))?;
    if size != file.size_bytes {
        return Err(format!(
            "{} has {size} bytes but the compiled contract expects {} bytes",
            file.name, file.size_bytes
        ));
    }
    if sha256 != file.sha256 {
        return Err(format!(
            "{} SHA-256 does not match the compiled package contract",
            file.name
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
struct InstalledManifest {
    schema_version: u32,
    package_version: String,
    prompt_version: String,
    model: InstalledManifestModel,
    quantization: InstalledManifestQuantization,
    files: Vec<InstalledManifestFile>,
}

#[derive(Deserialize)]
struct InstalledManifestModel {
    revision: String,
}

#[derive(Deserialize)]
struct InstalledManifestQuantization {
    #[serde(rename = "type")]
    quantization_type: String,
}

#[derive(Deserialize)]
struct InstalledManifestFile {
    name: String,
    size_bytes: u64,
    sha256: String,
}

fn verify_manifest_contents(dir: &Path, contract: &ModelDownloadContract) -> Result<(), String> {
    let manifest_path = dir.join("manifest.json");
    let bytes = fs::read(&manifest_path)
        .map_err(|error| format!("manifest.json cannot be read: {error}"))?;
    let manifest: InstalledManifest = serde_json::from_slice(&bytes)
        .map_err(|error| format!("manifest.json is invalid JSON: {error}"))?;
    if manifest.schema_version != contract.schema_version
        || manifest.package_version != contract.package_version
        || manifest.prompt_version != contract.prompt_version
        || manifest.model.revision != contract.model.revision
        || manifest.quantization.quantization_type != contract.quantization.quantization_type
    {
        return Err(
            "manifest.json metadata does not match the compiled model package contract".to_string(),
        );
    }
    let expected = contract
        .files
        .iter()
        .filter(|file| file.name != "manifest.json")
        .map(|file| (file.name.as_str(), file))
        .collect::<BTreeMap<_, _>>();
    if manifest.files.len() != expected.len() {
        return Err(format!(
            "manifest.json lists {} payload files but {} are required",
            manifest.files.len(),
            expected.len()
        ));
    }
    let mut seen = BTreeSet::new();
    for file in &manifest.files {
        if !seen.insert(file.name.as_str()) {
            return Err(format!("manifest.json repeats {}", file.name));
        }
        let Some(expected_file) = expected.get(file.name.as_str()) else {
            return Err(format!("manifest.json lists unexpected file {}", file.name));
        };
        if file.size_bytes != expected_file.size_bytes || file.sha256 != expected_file.sha256 {
            return Err(format!(
                "manifest.json size or SHA-256 for {} does not match the compiled contract",
                file.name
            ));
        }
    }
    for name in expected.keys() {
        if !seen.contains(name) {
            return Err(format!("manifest.json omits {name}"));
        }
    }
    Ok(())
}

/// Verify every file of an installed package against the compiled models.json
/// hashes and then validate the semantic manifest contents. The manifest file
/// itself is verified first, so payload verification is anchored in the exact
/// published package contract rather than in replaceable local metadata.
pub fn verify_package_dir(dir: &Path, contract: &ModelDownloadContract) -> Result<u64, String> {
    validate_contract_shape(contract)?;
    match fs::symlink_metadata(dir) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(format!(
                "model package folder {} must be a real directory, not a symlink",
                dir.display()
            ));
        }
        Ok(metadata) if !metadata.is_dir() => {
            return Err(format!(
                "model package path {} is not a directory",
                dir.display()
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!("model package folder {} is missing", dir.display()));
        }
        Err(error) => {
            return Err(format!(
                "model package folder {} cannot be inspected: {error}",
                dir.display()
            ));
        }
    }
    let expected_names = contract
        .files
        .iter()
        .map(|file| file.name.as_str())
        .collect::<BTreeSet<_>>();
    let mut actual_names = BTreeSet::new();
    for entry in
        fs::read_dir(dir).map_err(|error| format!("cannot list {}: {error}", dir.display()))?
    {
        let entry = entry.map_err(|error| format!("cannot list {}: {error}", dir.display()))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "model package contains a non-UTF-8 file name".to_string())?;
        actual_names.insert(name);
    }
    if actual_names.len() != expected_names.len()
        || !actual_names
            .iter()
            .all(|name| expected_names.contains(name.as_str()))
    {
        return Err(
            "model package folder does not contain exactly the published file set".to_string(),
        );
    }
    for file in &contract.files {
        verify_file(dir, file)?;
    }
    verify_manifest_contents(dir, contract)?;
    Ok(contract
        .files
        .iter()
        .map(|file| file.size_bytes)
        .sum::<u64>())
}

fn partial_bytes(path: &Path, expected_size: u64) -> u64 {
    fs::metadata(path)
        .map(|metadata| metadata.len().min(expected_size))
        .unwrap_or(0)
}

fn staging_resume_bytes(staging: &Path, contract: &ModelDownloadContract) -> u64 {
    contract
        .files
        .iter()
        .map(|file| {
            if verify_file(staging, file).is_ok() {
                file.size_bytes
            } else {
                partial_bytes(
                    &staging.join(format!("{}.part", file.name)),
                    file.size_bytes,
                )
            }
        })
        .sum()
}

fn path_present(path: &Path) -> bool {
    path.exists() || fs::symlink_metadata(path).is_ok()
}

pub fn inspect_local_package(
    models_root: &Path,
    contract: &ModelDownloadContract,
) -> ModelPackageState {
    let package = package_dir(models_root, contract);
    if path_present(&package) {
        return match verify_package_dir(&package, contract) {
            Ok(size_bytes) => ModelPackageState::Installed { size_bytes },
            Err(reason) => ModelPackageState::Corrupt { reason },
        };
    }
    let staging = staging_dir(models_root, contract);
    if staging.exists() {
        return ModelPackageState::Incomplete {
            resumed_bytes: staging_resume_bytes(&staging, contract),
        };
    }
    ModelPackageState::Missing
}

fn check_cancelled(cancel: &AtomicBool) -> Result<(), ModelDownloadError> {
    if cancel.load(Ordering::Relaxed) {
        Err(ModelDownloadError::Cancelled)
    } else {
        Ok(())
    }
}

fn emit_progress(
    progress: &mut impl FnMut(DownloadProgress),
    file: &ModelFileContract,
    file_index: usize,
    file_count: usize,
    file_bytes: u64,
    finished_before_file: u64,
    total_size: u64,
) {
    progress(DownloadProgress {
        file_name: file.name.clone(),
        file_index,
        file_count,
        file_bytes,
        file_size: file.size_bytes,
        total_bytes: finished_before_file
            .saturating_add(file_bytes)
            .min(total_size),
        total_size,
    });
}

fn remove_file_quietly(path: &Path) {
    let _ = fs::remove_file(path);
}

fn rename_part_if_complete(staging: &Path, file: &ModelFileContract) -> Result<bool, String> {
    let part = staging.join(format!("{}.part", file.name));
    let destination = staging.join(&file.name);
    if verify_file(staging, file).is_ok() {
        remove_file_quietly(&part);
        return Ok(true);
    }
    let Ok(metadata) = fs::metadata(&part) else {
        return Ok(false);
    };
    if metadata.len() == file.size_bytes {
        let digest = sha256_file(&part)?;
        if digest == file.sha256 {
            remove_file_quietly(&destination);
            fs::rename(&part, &destination).map_err(|error| {
                format!(
                    "could not atomically rename verified {}.part into place: {error}",
                    file.name
                )
            })?;
            return Ok(true);
        }
    }
    if metadata.len() >= file.size_bytes {
        remove_file_quietly(&part);
    }
    Ok(false)
}

fn download_agent() -> ureq::Agent {
    crate::http::install_rustls_ring_provider();
    ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .timeout_resolve(Some(Duration::from_secs(30)))
            .timeout_connect(Some(Duration::from_secs(30)))
            .timeout_send_request(Some(Duration::from_secs(30)))
            .timeout_recv_response(Some(Duration::from_secs(60)))
            .timeout_per_read(Some(Duration::from_secs(30)))
            .build(),
    )
}

fn download_one_file(
    contract: &ModelDownloadContract,
    staging: &Path,
    file: &ModelFileContract,
    file_index: usize,
    file_count: usize,
    finished_before_file: u64,
    cancel: &AtomicBool,
    progress: &mut impl FnMut(DownloadProgress),
) -> Result<(), ModelDownloadError> {
    check_cancelled(cancel)?;
    if rename_part_if_complete(staging, file).map_err(ModelDownloadError::Failed)? {
        emit_progress(
            progress,
            file,
            file_index,
            file_count,
            file.size_bytes,
            finished_before_file,
            contract.download_size_bytes,
        );
        return Ok(());
    }

    let part = staging.join(format!("{}.part", file.name));
    let destination = staging.join(&file.name);
    let mut position = fs::metadata(&part)
        .map(|metadata| metadata.len())
        .unwrap_or(0);
    if position > file.size_bytes {
        remove_file_quietly(&part);
        position = 0;
    }

    let agent = download_agent();
    let mut request = agent.get(&file.url).header("Accept-Encoding", "identity");
    if position > 0 {
        request = request.header("Range", format!("bytes={position}-"));
    }
    let response = request.call().map_err(|error| {
        ModelDownloadError::Failed(format!("{} download failed: {error}", file.name))
    })?;
    let status = response.status().as_u16();
    let append = if position == 0 {
        status == 200
    } else if status == 206 {
        true
    } else if status == 200 {
        position = 0;
        false
    } else {
        return Err(ModelDownloadError::Failed(format!(
            "{} download returned unexpected HTTP status {status}",
            file.name
        )));
    };
    if !append && position != 0 {
        return Err(ModelDownloadError::Failed(format!(
            "{} download did not honor the requested resume range",
            file.name
        )));
    }

    let mut output = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .append(append)
        .truncate(!append)
        .open(&part)
        .map_err(|error| {
            ModelDownloadError::Failed(format!(
                "could not open {} for writing: {error}",
                part.display()
            ))
        })?;
    let mut reader = response.into_body().into_reader();
    let mut buffer = vec![0_u8; DOWNLOAD_CHUNK_BYTES];
    let mut last_emitted = position;
    emit_progress(
        progress,
        file,
        file_index,
        file_count,
        position,
        finished_before_file,
        contract.download_size_bytes,
    );
    loop {
        check_cancelled(cancel)?;
        let read = reader.read(&mut buffer).map_err(|error| {
            ModelDownloadError::Failed(format!("{} download read failed: {error}", file.name))
        })?;
        if read == 0 {
            break;
        }
        output.write_all(&buffer[..read]).map_err(|error| {
            ModelDownloadError::Failed(format!("could not write {}: {error}", part.display()))
        })?;
        position = position.saturating_add(read as u64);
        if position > file.size_bytes {
            remove_file_quietly(&part);
            return Err(ModelDownloadError::Failed(format!(
                "{} downloaded more bytes than the compiled package contract allows",
                file.name
            )));
        }
        if position == file.size_bytes
            || position.saturating_sub(last_emitted) >= PROGRESS_EMIT_INTERVAL_BYTES
        {
            emit_progress(
                progress,
                file,
                file_index,
                file_count,
                position,
                finished_before_file,
                contract.download_size_bytes,
            );
            last_emitted = position;
        }
    }
    output.flush().map_err(|error| {
        ModelDownloadError::Failed(format!(
            "could not finish writing {}: {error}",
            part.display()
        ))
    })?;
    drop(output);
    check_cancelled(cancel)?;

    if position != file.size_bytes {
        return Err(ModelDownloadError::Failed(format!(
            "{} download ended at {position} of {} bytes; restart or resume the download",
            file.name, file.size_bytes
        )));
    }
    let digest = sha256_file(&part).map_err(ModelDownloadError::Failed)?;
    if digest != file.sha256 {
        remove_file_quietly(&part);
        return Err(ModelDownloadError::Failed(format!(
            "{} SHA-256 did not match the compiled package contract; the corrupt partial file was discarded",
            file.name
        )));
    }
    remove_file_quietly(&destination);
    fs::rename(&part, &destination).map_err(|error| {
        ModelDownloadError::Failed(format!(
            "could not atomically rename verified {}.part into place: {error}",
            file.name
        ))
    })?;
    emit_progress(
        progress,
        file,
        file_index,
        file_count,
        file.size_bytes,
        finished_before_file,
        contract.download_size_bytes,
    );
    Ok(())
}

fn remove_tree_if_present(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            fs::remove_dir_all(path)
                .map_err(|error| format!("could not remove {}: {error}", path.display()))
        }
        Ok(_) => fs::remove_file(path)
            .map_err(|error| format!("could not remove {}: {error}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("could not inspect {}: {error}", path.display())),
    }
}

fn remove_staging_extras(staging: &Path, contract: &ModelDownloadContract) -> Result<(), String> {
    let mut allowed = BTreeSet::new();
    for file in &contract.files {
        allowed.insert(file.name.clone());
        allowed.insert(format!("{}.part", file.name));
    }
    for entry in fs::read_dir(staging)
        .map_err(|error| format!("cannot list {}: {error}", staging.display()))?
    {
        let entry = entry.map_err(|error| format!("cannot list {}: {error}", staging.display()))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "model staging contains a non-UTF-8 file name".to_string())?;
        if !allowed.contains(&name) {
            remove_tree_if_present(&entry.path())?;
        }
    }
    Ok(())
}

fn install_staging_package(
    models_root: &Path,
    contract: &ModelDownloadContract,
) -> Result<(), String> {
    let staging = staging_dir(models_root, contract);
    let package = package_dir(models_root, contract);
    let backup = backup_dir(models_root, contract);
    remove_staging_extras(&staging, contract)?;
    verify_package_dir(&staging, contract)?;

    if path_present(&package) && verify_package_dir(&package, contract).is_ok() {
        let _ = remove_tree_if_present(&staging);
        return Ok(());
    }

    remove_tree_if_present(&backup)?;
    let had_package = path_present(&package);
    if had_package {
        fs::rename(&package, &backup).map_err(|error| {
            format!(
                "could not move the existing corrupt model package aside before replacement: {error}"
            )
        })?;
    }
    if let Err(error) = fs::rename(&staging, &package) {
        if had_package {
            let _ = fs::rename(&backup, &package);
        }
        return Err(format!(
            "could not atomically move the verified model package into place: {error}"
        ));
    }
    if had_package {
        let _ = remove_tree_if_present(&backup);
    }
    Ok(())
}

/// Download the complete model package through the explicit Settings action.
/// Files are written as `<name>.part`, hash-verified before rename, and the
/// finished staging directory is atomically moved into the final package path.
/// Existing verified files and partial `.part` data are reused; invalid data is
/// discarded rather than silently trusted.
pub fn download_package(
    contract: &ModelDownloadContract,
    models_root: &Path,
    cancel: &AtomicBool,
    mut progress: impl FnMut(DownloadProgress),
) -> Result<PathBuf, ModelDownloadError> {
    validate_contract_shape(contract).map_err(ModelDownloadError::Failed)?;
    check_cancelled(cancel)?;
    fs::create_dir_all(models_root).map_err(|error| {
        ModelDownloadError::Failed(format!(
            "could not create {}: {error}",
            models_root.display()
        ))
    })?;
    let staging = staging_dir(models_root, contract);
    match fs::symlink_metadata(&staging) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(ModelDownloadError::Failed(format!(
                "model download staging folder {} is a symlink; remove it instead of writing outside the model directory",
                staging.display()
            )));
        }
        Ok(metadata) if !metadata.is_dir() => {
            return Err(ModelDownloadError::Failed(format!(
                "model download staging path {} is not a directory",
                staging.display()
            )));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(ModelDownloadError::Failed(format!(
                "model download staging folder {} cannot be inspected: {error}",
                staging.display()
            )));
        }
    }
    fs::create_dir_all(&staging).map_err(|error| {
        ModelDownloadError::Failed(format!(
            "could not create model download staging folder {}: {error}",
            staging.display()
        ))
    })?;

    let manifest_index = contract
        .files
        .iter()
        .position(|file| file.name == "manifest.json")
        .ok_or_else(|| ModelDownloadError::Failed("models.json omits manifest.json".to_string()))?;
    let mut ordered_indices = vec![manifest_index];
    ordered_indices.extend((0..contract.files.len()).filter(|index| *index != manifest_index));

    let mut finished_bytes = 0_u64;
    for (download_order, contract_index) in ordered_indices.iter().enumerate() {
        let file = &contract.files[*contract_index];
        download_one_file(
            contract,
            &staging,
            file,
            download_order,
            contract.files.len(),
            finished_bytes,
            cancel,
            &mut progress,
        )?;
        finished_bytes = finished_bytes.saturating_add(file.size_bytes);
    }
    check_cancelled(cancel)?;
    install_staging_package(models_root, contract).map_err(ModelDownloadError::Failed)?;
    Ok(package_dir(models_root, contract))
}

/// Remove only the exact package/staging/backup directory names owned by this
/// feature below the application data `models` root. Settings and unrelated
/// user data are deliberately outside this boundary.
pub fn remove_model_package(
    models_root: &Path,
    contract: &ModelDownloadContract,
) -> Result<bool, String> {
    validate_contract_shape(contract)?;
    let mut removed = false;
    for path in [
        package_dir(models_root, contract),
        staging_dir(models_root, contract),
        backup_dir(models_root, contract),
    ] {
        if path_present(&path) {
            remove_tree_if_present(&path)?;
            removed = true;
        }
    }
    Ok(removed)
}

pub fn about_text(contract: &ModelDownloadContract) -> String {
    format!(
        "Name: FLAN-T5-small ({}) · quantized {} GGUF\nVersion/package: {} · prompt {} · candle {}\nLicence: {} · upstream copyright: {}\nUpstream: {}\nSource: {}\nSize: {} ({} bytes) across {} hashed files. The package is not bundled; it is downloaded only after clicking Download model.\n\nModification notice: model.gguf is a modified copy of the upstream model.safetensors weights, quantized locally by Space Net Monitor. tokenizer.json and config.json are unmodified pinned upstream files. The installed MODEL-NOTICE.txt carries this same attribution and modification statement.\n\nApache License, Version 2.0:\n{}",
        contract.model.id,
        contract.quantization.quantization_type,
        contract.package_version,
        contract.prompt_version,
        contract.quantization.candle_version,
        contract.model.licence,
        contract.model.copyright,
        contract.model.upstream_url,
        contract.source_url,
        crate::assistant::settings::format_bytes(contract.download_size_bytes),
        grouped_bytes(contract.download_size_bytes),
        contract.files.len(),
        APACHE_LICENSE_TEXT.trim()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;
    use std::net::TcpListener;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let unique = format!(
                "snm-model-package-test-{}-{}-{name}",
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

    fn file_contract(name: &str, bytes: &[u8], base_url: &str) -> ModelFileContract {
        ModelFileContract {
            name: name.to_string(),
            sha256: hex_lower(Sha256::digest(bytes)),
            size_bytes: bytes.len() as u64,
            url: format!("{base_url}/{name}"),
        }
    }

    fn make_contract(
        payloads: &BTreeMap<&'static str, Vec<u8>>,
        base_url: &str,
    ) -> (ModelDownloadContract, Vec<u8>) {
        let payload_entries = payloads
            .iter()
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
            r#"{{"schema_version":1,"package_version":"test-v1","prompt_version":"plain-v1","model":{{"revision":"test-revision"}},"quantization":{{"type":"q6k"}},"files":[{payload_entries}]}}"#
        ).into_bytes();
        let mut files = payloads
            .iter()
            .map(|(name, bytes)| file_contract(name, bytes, base_url))
            .collect::<Vec<_>>();
        files.push(file_contract("manifest.json", &manifest, base_url));
        let total = files.iter().map(|file| file.size_bytes).sum();
        (
            ModelDownloadContract {
                schema_version: 1,
                package_version: "test-v1".to_string(),
                directory_name: "flan-t5-small-test-v1".to_string(),
                model: ModelMetadata {
                    copyright: "fixture".to_string(),
                    id: "fixture/model".to_string(),
                    licence: "Apache-2.0".to_string(),
                    revision: "test-revision".to_string(),
                    upstream_url: "https://example.invalid/upstream".to_string(),
                },
                quantization: QuantizationMetadata {
                    candle_revision: "fixture".to_string(),
                    candle_version: "0.11.1".to_string(),
                    tool: "fixture".to_string(),
                    quantization_type: "q6k".to_string(),
                },
                prompt_version: "plain-v1".to_string(),
                release_tag: "fixture".to_string(),
                source_url: "https://example.invalid/release".to_string(),
                download_size_bytes: total,
                files,
            },
            manifest,
        )
    }

    fn fixture_payloads() -> BTreeMap<&'static str, Vec<u8>> {
        BTreeMap::from([
            ("MODEL-NOTICE.txt", b"fixture notice".to_vec()),
            ("config.json", br#"{"model_type":"t5"}"#.to_vec()),
            ("model.gguf", b"GGUFfixture-model".to_vec()),
            ("tokenizer.json", br#"{"tokenizer":true}"#.to_vec()),
        ])
    }

    fn write_package(
        dir: &Path,
        contract: &ModelDownloadContract,
        manifest: &[u8],
        payloads: &BTreeMap<&'static str, Vec<u8>>,
    ) {
        fs::create_dir_all(dir).expect("package directory is created");
        for (name, bytes) in payloads {
            fs::write(dir.join(name), bytes).expect("payload is written");
        }
        fs::write(dir.join("manifest.json"), manifest).expect("manifest is written");
        assert!(verify_package_dir(dir, contract).is_ok());
    }

    #[test]
    fn embedded_contract_is_exact_github_release_contract() {
        let contract = embedded_contract().expect("embedded models.json parses");
        assert_eq!(contract.release_tag, EXPECTED_RELEASE_TAG);
        assert_eq!(contract.package_version, "v1");
        assert_eq!(contract.directory_name, "flan-t5-small-v1");
        assert_eq!(contract.prompt_version, "plain-v1");
        assert_eq!(contract.quantization.quantization_type, "q6k");
        assert_eq!(contract.files.len(), 5);
        assert_eq!(contract.download_size_bytes, 80_660_980);
        assert!(
            contract
                .files
                .iter()
                .all(|file| file.url.starts_with(GITHUB_MODEL_RELEASE_BASE))
        );
        assert!(
            contract
                .files
                .iter()
                .any(|file| file.name == "manifest.json")
        );
        assert!(about_text(contract).contains("Apache-2.0"));
        assert!(about_text(contract).contains("80,660,980 bytes"));
    }

    #[test]
    fn package_verification_detects_hash_manifest_and_extra_file_damage() {
        let temp = TempDir::new("verify-corruption");
        let payloads = fixture_payloads();
        let (contract, manifest) = make_contract(&payloads, "https://example.invalid/model");
        let package = temp.0.join("flan-t5-small-test-v1");
        write_package(&package, &contract, &manifest, &payloads);
        assert!(verify_package_dir(&package, &contract).is_ok());

        fs::write(package.join("tokenizer.json"), br#"{"tokenizer":null}"#)
            .expect("payload corrupted");
        assert!(
            verify_package_dir(&package, &contract)
                .unwrap_err()
                .contains("SHA-256")
        );
        write_package(&package, &contract, &manifest, &payloads);
        fs::write(package.join("extra.txt"), b"extra").expect("extra file written");
        assert!(
            verify_package_dir(&package, &contract)
                .unwrap_err()
                .contains("exactly")
        );
        fs::remove_file(package.join("extra.txt")).expect("extra file removed");
        fs::write(package.join("manifest.json"), b"{}").expect("manifest corrupted");
        assert!(verify_package_dir(&package, &contract).is_err());
    }

    struct MockServer {
        base_url: String,
        address: std::net::SocketAddr,
        stop: std::sync::Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl MockServer {
        fn start(files: BTreeMap<String, Vec<u8>>) -> Self {
            let listener = TcpListener::bind(("127.0.0.1", 0)).expect("mock server binds");
            let address = listener.local_addr().expect("mock server address");
            let stop = std::sync::Arc::new(AtomicBool::new(false));
            let worker_stop = std::sync::Arc::clone(&stop);
            let thread = std::thread::spawn(move || {
                while !worker_stop.load(Ordering::Relaxed) {
                    let Ok((mut stream, _)) = listener.accept() else {
                        break;
                    };
                    let mut reader = std::io::BufReader::new(match stream.try_clone() {
                        Ok(clone) => clone,
                        Err(_) => continue,
                    });
                    let mut request_line = String::new();
                    if reader.read_line(&mut request_line).is_err() {
                        continue;
                    }
                    let path = request_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .trim_start_matches('/')
                        .to_string();
                    let mut range_start = None::<u64>;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).is_err() || line == "\r\n" || line.is_empty()
                        {
                            break;
                        }
                        let lower = line.to_ascii_lowercase();
                        if lower.starts_with("range:") {
                            range_start = lower
                                .split_once("bytes=")
                                .and_then(|(_, value)| value.split('-').next())
                                .and_then(|value| value.trim().parse::<u64>().ok());
                        }
                    }
                    let Some(bytes) = files.get(&path) else {
                        let body = b"not found";
                        let _ = write!(
                            stream,
                            "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(body);
                        continue;
                    };
                    let start = range_start.unwrap_or(0).min(bytes.len() as u64) as usize;
                    let status = if range_start.is_some() {
                        "206 Partial Content"
                    } else {
                        "200 OK"
                    };
                    let body = &bytes[start..];
                    let _ = write!(
                        stream,
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(body);
                }
            });
            Self {
                base_url: format!("http://{address}"),
                address,
                stop,
                thread: Some(thread),
            }
        }
    }

    impl Drop for MockServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            let _ = std::net::TcpStream::connect(self.address);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    fn server_files(
        contract: &ModelDownloadContract,
        manifest: &[u8],
        payloads: &BTreeMap<&'static str, Vec<u8>>,
    ) -> BTreeMap<String, Vec<u8>> {
        let mut files = payloads
            .iter()
            .map(|(name, bytes)| ((*name).to_string(), bytes.clone()))
            .collect::<BTreeMap<_, _>>();
        files.insert("manifest.json".to_string(), manifest.to_vec());
        assert_eq!(files.len(), contract.files.len());
        files
    }

    #[test]
    fn download_state_machine_installs_and_resumes_through_mock_server() {
        let temp = TempDir::new("download-resume");
        let payloads = fixture_payloads();
        let (mut contract, manifest) = make_contract(&payloads, "http://placeholder");
        let files = server_files(&contract, &manifest, &payloads);
        let server = MockServer::start(files);
        for file in &mut contract.files {
            file.url = format!("{}/{}", server.base_url, file.name);
        }
        let models_root = temp.0.join("models");
        let staging = staging_dir(&models_root, &contract);
        fs::create_dir_all(&staging).expect("staging exists");
        let first = &contract.files[0];
        let first_bytes = &payloads[first.name.as_str()];
        let partial_len = first_bytes.len().min(4);
        fs::write(
            staging.join(format!("{}.part", first.name)),
            &first_bytes[..partial_len],
        )
        .expect("partial file is seeded");

        let cancel = AtomicBool::new(false);
        let mut events = Vec::new();
        let installed =
            download_package(&contract, &models_root, &cancel, |event| events.push(event))
                .expect("download completes");
        assert_eq!(installed, package_dir(&models_root, &contract));
        assert!(verify_package_dir(&installed, &contract).is_ok());
        assert!(
            events
                .iter()
                .any(|event| event.file_name == "manifest.json")
        );
        assert_eq!(events.last().map(DownloadProgress::percent), Some(100));
        assert!(matches!(
            inspect_local_package(&models_root, &contract),
            ModelPackageState::Installed { .. }
        ));
    }

    #[test]
    fn download_hash_failure_leaves_package_missing_and_cancellation_is_explicit() {
        let temp = TempDir::new("download-failure");
        let payloads = fixture_payloads();
        let (mut contract, manifest) = make_contract(&payloads, "http://placeholder");
        let mut files = server_files(&contract, &manifest, &payloads);
        files.insert("model.gguf".to_string(), b"corrupted-network".to_vec());
        let server = MockServer::start(files);
        for file in &mut contract.files {
            file.url = format!("{}/{}", server.base_url, file.name);
        }
        let models_root = temp.0.join("models");
        let cancel = AtomicBool::new(false);
        let result = download_package(&contract, &models_root, &cancel, |_| {});
        assert!(matches!(result, Err(ModelDownloadError::Failed(_))));
        assert!(!package_dir(&models_root, &contract).exists());

        #[cfg(unix)]
        {
            let outside = temp.0.join("outside-staging");
            fs::create_dir_all(&outside).expect("outside directory exists");
            fs::remove_dir_all(staging_dir(&models_root, &contract))
                .expect("existing staging directory is removed for the symlink fixture");
            std::os::unix::fs::symlink(&outside, staging_dir(&models_root, &contract))
                .expect("staging symlink is created");
            let result = download_package(&contract, &models_root, &AtomicBool::new(false), |_| {});
            assert!(matches!(result, Err(ModelDownloadError::Failed(_))));
            assert!(
                outside
                    .read_dir()
                    .expect("outside directory reads")
                    .next()
                    .is_none()
            );
            fs::remove_file(staging_dir(&models_root, &contract))
                .expect("staging symlink is removed");
        }

        let cancel = AtomicBool::new(true);
        let result = download_package(&contract, &models_root, &cancel, |_| {});
        assert!(matches!(result, Err(ModelDownloadError::Cancelled)));
    }

    #[test]
    fn atomic_install_replaces_corrupt_package_and_remove_is_bounded() {
        let temp = TempDir::new("replace-remove");
        let payloads = fixture_payloads();
        let (mut contract, manifest) = make_contract(&payloads, "http://placeholder");
        let files = server_files(&contract, &manifest, &payloads);
        let server = MockServer::start(files);
        for file in &mut contract.files {
            file.url = format!("{}/{}", server.base_url, file.name);
        }
        let models_root = temp.0.join("models");
        let package = package_dir(&models_root, &contract);
        fs::create_dir_all(&package).expect("corrupt package exists");
        fs::write(package.join("model.gguf"), b"corrupt").expect("corrupt file exists");
        assert!(matches!(
            inspect_local_package(&models_root, &contract),
            ModelPackageState::Corrupt { .. }
        ));
        let cancel = AtomicBool::new(false);
        download_package(&contract, &models_root, &cancel, |_| {}).expect("replacement installs");
        assert!(verify_package_dir(&package, &contract).is_ok());
        assert!(remove_model_package(&models_root, &contract).expect("removal succeeds"));
        assert!(!package.exists());
        assert!(!staging_dir(&models_root, &contract).exists());
        assert!(matches!(
            inspect_local_package(&models_root, &contract),
            ModelPackageState::Missing
        ));
    }
}
