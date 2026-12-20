use crate::model::{ModelIntegrity, inspect_model_package, inspect_model_package_with_integrity};
use crate::protocol::{
    ERROR_INPUT_REJECTED, ERROR_VERSION_MISMATCH, Hello, MAX_MESSAGE_BYTES, MAX_OUTPUT_TOKENS,
    Message, Rewrite, RewriteResult, read_limited_line, write_message,
};
use crate::{build_id, max_configurable_threads, version};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

pub const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
pub const MODEL_LOAD_TIMEOUT: Duration = Duration::from_secs(20);
pub const REWRITE_TIMEOUT: Duration = Duration::from_secs(15);
pub const TIMEOUT_BACKOFF: Duration = Duration::from_secs(10 * 60);
pub const AUTOMATIC_DISABLE_FAILURE_STREAK: u32 = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelperClientConfig {
    pub helper_path: PathBuf,
    pub model_dir: PathBuf,
    pub threads: usize,
    pub idle_timeout: Duration,
    pub expected_version: String,
    pub expected_build_id: String,
    pub model_integrity: Option<ModelIntegrity>,
}

impl HelperClientConfig {
    pub fn for_current_build(
        helper_path: PathBuf,
        model_dir: PathBuf,
        threads: usize,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            helper_path,
            model_dir,
            threads,
            idle_timeout,
            expected_version: version().to_string(),
            expected_build_id: build_id(),
            model_integrity: None,
        }
    }

    pub fn with_model_integrity(mut self, integrity: ModelIntegrity) -> Self {
        self.model_integrity = Some(integrity);
        self
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.helper_path.as_os_str().is_empty() {
            return Err("helper path must not be empty".to_string());
        }
        if self.model_dir.as_os_str().is_empty() {
            return Err("model directory must not be empty".to_string());
        }
        let maximum = max_configurable_threads();
        if !(1..=maximum).contains(&self.threads) {
            return Err(format!(
                "helper thread count must be between 1 and {maximum}, got {}",
                self.threads
            ));
        }
        if self.idle_timeout.is_zero() {
            return Err("helper idle timeout must be nonzero".to_string());
        }
        Ok(())
    }
}

pub fn helper_binary_near_current_exe() -> io::Result<PathBuf> {
    let current = std::env::current_exe()?;
    let name = if cfg!(windows) {
        "spacenetmon-ai.exe"
    } else {
        "spacenetmon-ai"
    };
    Ok(current.with_file_name(name))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RewriteSuccess {
    pub text: String,
    pub tokens: u32,
    pub ms: u64,
}

#[derive(Debug)]
pub enum HelperClientError {
    Minimized,
    Backoff {
        remaining: Duration,
    },
    InvalidConfiguration(String),
    ModelUnavailable {
        code: String,
        message: String,
    },
    Spawn(String),
    Io(String),
    Handshake(String),
    VersionMismatch {
        expected: String,
        actual: String,
    },
    Protocol(String),
    Timeout {
        first_load: bool,
    },
    ProcessEnded,
    HelperReported {
        id: u64,
        code: String,
        message: String,
    },
}

impl HelperClientError {
    fn fatal_to_process(&self) -> bool {
        !matches!(
            self,
            Self::Minimized
                | Self::Backoff { .. }
                | Self::InvalidConfiguration(_)
                | Self::ModelUnavailable { .. }
                | Self::HelperReported { .. }
        )
    }

    fn counts_toward_failure_streak(&self) -> bool {
        match self {
            Self::Minimized | Self::Backoff { .. } | Self::InvalidConfiguration(_) => false,
            // Input rejection is a property of the caller-supplied masked text,
            // not a helper/model failure. AI13 pre-validates input, but even an
            // unexpected rejection must not disable the model by itself.
            Self::HelperReported { code, .. } if code == ERROR_INPUT_REJECTED => false,
            _ => true,
        }
    }
}

impl Display for HelperClientError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Minimized => formatter.write_str(
                "the application window is minimized, so no new Assistant model work was started",
            ),
            Self::Backoff { remaining } => write!(
                formatter,
                "Assistant model helper is backing off for {} more seconds after a timeout",
                remaining.as_secs()
            ),
            Self::InvalidConfiguration(error) => {
                write!(formatter, "invalid helper configuration: {error}")
            }
            Self::ModelUnavailable { code, message } => {
                write!(
                    formatter,
                    "Assistant model package is unavailable ({code}): {message}"
                )
            }
            Self::Spawn(error) => {
                write!(formatter, "could not start the Assistant helper: {error}")
            }
            Self::Io(error) => write!(formatter, "Assistant helper I/O failed: {error}"),
            Self::Handshake(error) => {
                write!(formatter, "Assistant helper handshake failed: {error}")
            }
            Self::VersionMismatch { expected, actual } => write!(
                formatter,
                "Assistant helper build mismatch: expected {expected}, got {actual}"
            ),
            Self::Protocol(error) => write!(formatter, "Assistant helper protocol error: {error}"),
            Self::Timeout { first_load } => {
                if *first_load {
                    formatter
                        .write_str("Assistant helper timed out during first model load/rewrite")
                } else {
                    formatter.write_str("Assistant helper rewrite timed out")
                }
            }
            Self::ProcessEnded => formatter.write_str("Assistant helper process ended"),
            Self::HelperReported { id, code, message } => {
                write!(
                    formatter,
                    "Assistant helper rejected rewrite {id} with {code}: {message}"
                )
            }
        }
    }
}

impl Error for HelperClientError {}

enum StdoutEvent {
    Message(Message),
    Invalid(String),
    Ended,
}

struct RunningHelper {
    child: Child,
    stdin: ChildStdin,
    events: Receiver<StdoutEvent>,
    first_rewrite: bool,
}

impl RunningHelper {
    fn id(&self) -> u32 {
        self.child.id()
    }

    fn terminate(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for RunningHelper {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn drain_stderr(stderr: impl io::Read + Send + 'static) {
    thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        loop {
            match read_limited_line(&mut reader, 4096) {
                Ok(Some(_)) | Err(crate::protocol::LineReadError::Oversized { .. }) => {}
                Ok(None) | Err(_) => return,
            }
        }
    });
}

fn spawn_stdout_reader(stdout: impl io::Read + Send + 'static) -> Receiver<StdoutEvent> {
    let (tx, rx) = sync_channel(4);
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            match read_limited_line(&mut reader, MAX_MESSAGE_BYTES) {
                Ok(Some(line)) => {
                    let event = match crate::protocol::parse_message(&line) {
                        Ok(message) => StdoutEvent::Message(message),
                        Err(error) => StdoutEvent::Invalid(error.to_string()),
                    };
                    if tx.send(event).is_err() {
                        return;
                    }
                }
                Ok(None) => {
                    let _ = tx.send(StdoutEvent::Ended);
                    return;
                }
                Err(crate::protocol::LineReadError::Oversized { limit }) => {
                    if tx
                        .send(StdoutEvent::Invalid(format!(
                            "helper output line exceeded the {limit}-byte protocol limit"
                        )))
                        .is_err()
                    {
                        return;
                    }
                }
                Err(error) => {
                    let _ = tx.send(StdoutEvent::Invalid(error.to_string()));
                    return;
                }
            }
        }
    });
    rx
}

fn spawn_process(config: &HelperClientConfig) -> Result<RunningHelper, HelperClientError> {
    let mut command = Command::new(&config.helper_path);
    command
        .arg("--model-dir")
        .arg(&config.model_dir)
        .arg("--threads")
        .arg(config.threads.to_string())
        .arg("--idle-timeout-seconds")
        .arg(config.idle_timeout.as_secs().max(1).to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|error| {
        HelperClientError::Spawn(format!("{}: {error}", config.helper_path.display()))
    })?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| HelperClientError::Spawn("helper stdin pipe was not created".to_string()))?;
    let stdout = child.stdout.take().ok_or_else(|| {
        HelperClientError::Spawn("helper stdout pipe was not created".to_string())
    })?;
    let stderr = child.stderr.take().ok_or_else(|| {
        HelperClientError::Spawn("helper stderr pipe was not created".to_string())
    })?;
    drain_stderr(stderr);
    let events = spawn_stdout_reader(stdout);
    Ok(RunningHelper {
        child,
        stdin,
        events,
        first_rewrite: true,
    })
}

fn validate_hello(hello: &Hello, config: &HelperClientConfig) -> Result<(), HelperClientError> {
    if hello.protocol != crate::protocol::PROTOCOL_VERSION {
        return Err(HelperClientError::Handshake(format!(
            "unsupported protocol version {} (expected {})",
            hello.protocol,
            crate::protocol::PROTOCOL_VERSION
        )));
    }
    if hello.version != config.expected_version || hello.build_id != config.expected_build_id {
        return Err(HelperClientError::VersionMismatch {
            expected: format!("{}:{}", config.expected_version, config.expected_build_id),
            actual: format!("{}:{}", hello.version, hello.build_id),
        });
    }
    Ok(())
}

fn wait_for_hello(
    events: &Receiver<StdoutEvent>,
    config: &HelperClientConfig,
) -> Result<Hello, HelperClientError> {
    match events.recv_timeout(HELLO_TIMEOUT) {
        Ok(StdoutEvent::Message(Message::Hello(hello))) => {
            validate_hello(&hello, config).map(|()| hello)
        }
        Ok(StdoutEvent::Message(other)) => Err(HelperClientError::Handshake(format!(
            "expected hello, received {}",
            other.message_type()
        ))),
        Ok(StdoutEvent::Invalid(error)) => Err(HelperClientError::Handshake(error)),
        Ok(StdoutEvent::Ended) => Err(HelperClientError::ProcessEnded),
        Err(RecvTimeoutError::Timeout) => Err(HelperClientError::Handshake(format!(
            "helper did not send hello within {} seconds",
            HELLO_TIMEOUT.as_secs()
        ))),
        Err(RecvTimeoutError::Disconnected) => Err(HelperClientError::ProcessEnded),
    }
}

pub struct AssistantHelperClient {
    config: HelperClientConfig,
    running: Option<RunningHelper>,
    next_id: u64,
    minimized: bool,
    failure_streak: u32,
    timeout_backoff_until: Option<Instant>,
}

impl AssistantHelperClient {
    pub fn new(config: HelperClientConfig) -> Result<Self, HelperClientError> {
        config
            .validate()
            .map_err(HelperClientError::InvalidConfiguration)?;
        Ok(Self {
            config,
            running: None,
            next_id: 1,
            minimized: false,
            failure_streak: 0,
            timeout_backoff_until: None,
        })
    }

    pub fn config(&self) -> &HelperClientConfig {
        &self.config
    }

    pub fn helper_process_id(&mut self) -> Option<u32> {
        self.running.as_ref().map(RunningHelper::id)
    }

    pub fn failure_streak(&self) -> u32 {
        self.failure_streak
    }

    /// AI55 makes the app switch the preference off after three consecutive
    /// failures. The client reports the threshold but deliberately does not
    /// mutate user settings itself.
    pub fn automatic_disable_recommended(&self) -> bool {
        self.failure_streak >= AUTOMATIC_DISABLE_FAILURE_STREAK
    }

    pub fn set_minimized(&mut self, minimized: bool) {
        self.minimized = minimized;
    }

    pub fn minimized(&self) -> bool {
        self.minimized
    }

    pub fn process_exited(&mut self) -> bool {
        let Some(running) = self.running.as_mut() else {
            return true;
        };
        match running.child.try_wait() {
            Ok(Some(_)) => {
                self.running = None;
                true
            }
            Ok(None) => false,
            Err(_) => {
                self.running = None;
                true
            }
        }
    }

    pub fn start(&mut self) -> Result<(), HelperClientError> {
        if self.running.is_some() && !self.process_exited() {
            return Ok(());
        }
        let inspection = match &self.config.model_integrity {
            Some(integrity) => {
                inspect_model_package_with_integrity(&self.config.model_dir, integrity)
            }
            None => inspect_model_package(&self.config.model_dir),
        };
        if let Err(error) = inspection {
            return Err(HelperClientError::ModelUnavailable {
                code: error.code().to_string(),
                message: error.message().to_string(),
            });
        }
        let mut running = spawn_process(&self.config)?;
        if let Err(error) = wait_for_hello(&running.events, &self.config) {
            running.terminate();
            return Err(error);
        }
        self.running = Some(running);
        Ok(())
    }

    pub fn stop(&mut self) {
        if let Some(mut running) = self.running.take() {
            running.terminate();
        }
    }

    pub fn rewrite(
        &mut self,
        masked_text: impl Into<String>,
        prompt_version: impl Into<String>,
    ) -> Result<RewriteSuccess, HelperClientError> {
        if self.minimized {
            return Err(HelperClientError::Minimized);
        }
        if let Some(until) = self.timeout_backoff_until {
            let now = Instant::now();
            if now < until {
                return Err(HelperClientError::Backoff {
                    remaining: until.duration_since(now),
                });
            }
            self.timeout_backoff_until = None;
        }
        let result = self.rewrite_after_gates(masked_text.into(), prompt_version.into());
        match &result {
            Ok(_) => {
                self.failure_streak = 0;
            }
            Err(error) if error.counts_toward_failure_streak() => {
                self.failure_streak = self.failure_streak.saturating_add(1);
                if matches!(error, HelperClientError::Timeout { .. }) {
                    self.timeout_backoff_until = Some(Instant::now() + TIMEOUT_BACKOFF);
                }
            }
            Err(_) => {}
        }
        result
    }

    fn rewrite_after_gates(
        &mut self,
        masked_text: String,
        prompt_version: String,
    ) -> Result<RewriteSuccess, HelperClientError> {
        if masked_text.len() > MAX_MESSAGE_BYTES {
            return Err(HelperClientError::Protocol(
                "masked rewrite input exceeds the protocol size limit".to_string(),
            ));
        }
        // If an already-started helper died between requests, report that crash
        // once instead of silently restarting it inside the same request. The
        // following request takes the normal lazy-start path, which keeps crash
        // evidence visible while still containing the failure outside the GUI.
        if self.running.is_some() && self.process_exited() {
            return Err(HelperClientError::ProcessEnded);
        }
        self.start()?;
        if self.running.is_none() {
            return Err(HelperClientError::ProcessEnded);
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let running = self
            .running
            .as_mut()
            .expect("running helper was checked above");
        let first_load = running.first_rewrite;
        let request = Message::Rewrite(Rewrite {
            id,
            masked_text,
            prompt_version,
            limits: crate::protocol::RewriteLimits {
                max_input_bytes: Some(MAX_MESSAGE_BYTES as u32),
                max_output_tokens: Some(MAX_OUTPUT_TOKENS),
                timeout_ms: Some(REWRITE_TIMEOUT.as_millis() as u32),
            },
        });
        if let Err(error) = write_message(&mut running.stdin, &request) {
            let error = HelperClientError::Io(error.to_string());
            self.stop();
            return Err(error);
        }
        let timeout = if first_load {
            MODEL_LOAD_TIMEOUT + REWRITE_TIMEOUT
        } else {
            REWRITE_TIMEOUT
        };
        let outcome = match running.events.recv_timeout(timeout) {
            Ok(StdoutEvent::Message(Message::Result(result))) if result.id == id => {
                running.first_rewrite = false;
                Ok(result)
            }
            Ok(StdoutEvent::Message(Message::Error(error_message)))
                if error_message.id == Some(id) =>
            {
                running.first_rewrite = false;
                Err(HelperClientError::HelperReported {
                    id,
                    code: error_message.code,
                    message: error_message.message,
                })
            }
            Ok(StdoutEvent::Message(message)) => Err(HelperClientError::Protocol(format!(
                "unexpected {} message while waiting for rewrite {id}",
                message.message_type()
            ))),
            Ok(StdoutEvent::Invalid(error)) => Err(HelperClientError::Protocol(error)),
            Ok(StdoutEvent::Ended) | Err(RecvTimeoutError::Disconnected) => {
                Err(HelperClientError::ProcessEnded)
            }
            Err(RecvTimeoutError::Timeout) => Err(HelperClientError::Timeout { first_load }),
        };
        match outcome {
            Ok(RewriteResult {
                text, tokens, ms, ..
            }) => Ok(RewriteSuccess { text, tokens, ms }),
            Err(error) => {
                if error.fatal_to_process() {
                    self.stop();
                }
                Err(error)
            }
        }
    }
}

impl Drop for AssistantHelperClient {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn missing_helper_message(path: &Path) -> String {
    format!(
        "Assistant helper binary {} is missing or cannot be executed; reinstall the same Space Net Monitor build",
        path.display()
    )
}

pub fn version_mismatch_code() -> &'static str {
    ERROR_VERSION_MISMATCH
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_enforces_thread_and_idle_bounds() {
        let helper = PathBuf::from("spacenetmon-ai");
        let model = PathBuf::from("model");
        assert!(
            AssistantHelperClient::new(HelperClientConfig::for_current_build(
                helper.clone(),
                model.clone(),
                0,
                Duration::from_secs(1),
            ))
            .is_err()
        );
        assert!(
            AssistantHelperClient::new(HelperClientConfig::for_current_build(
                helper.clone(),
                model.clone(),
                max_configurable_threads(),
                Duration::ZERO,
            ))
            .is_err()
        );
        assert!(
            AssistantHelperClient::new(HelperClientConfig::for_current_build(
                helper,
                model,
                1,
                Duration::from_secs(1),
            ))
            .is_ok()
        );
    }

    #[test]
    fn input_rejection_is_not_a_helper_failure_streak() {
        assert!(
            !HelperClientError::HelperReported {
                id: 1,
                code: ERROR_INPUT_REJECTED.to_string(),
                message: "unsupported prompt version".to_string(),
            }
            .counts_toward_failure_streak()
        );
        assert!(
            HelperClientError::HelperReported {
                id: 1,
                code: crate::protocol::ERROR_MODEL_CORRUPT.to_string(),
                message: "bad model".to_string(),
            }
            .counts_toward_failure_streak()
        );
    }

    #[test]
    fn minimized_gate_rejects_new_work_before_spawning() {
        let mut client = AssistantHelperClient::new(HelperClientConfig::for_current_build(
            PathBuf::from("/definitely/missing/spacenetmon-ai"),
            PathBuf::from("/definitely/missing/model"),
            1,
            Duration::from_secs(1),
        ))
        .expect("configuration is accepted");
        client.set_minimized(true);
        assert!(matches!(
            client.rewrite("masked", "plain-v1"),
            Err(HelperClientError::Minimized)
        ));
        assert!(client.helper_process_id().is_none());
    }
}
