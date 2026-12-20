use crate::isolation::{NetworkIsolationReport, apply_network_isolation, lower_process_priority};
use snm_ai::model::inspect_model_package;
use snm_ai::protocol::{
    ERROR_PROTOCOL, Hello, LineReadError, MAX_MESSAGE_BYTES, Message, PROTOCOL_VERSION,
    read_limited_line, write_message,
};
use snm_ai::{build_id, version};
use snm_ai_helper::engine::CandleT5Engine;
use snm_ai_helper::prompt::{MAX_OUTPUT_TOKENS, ensure_prompt_version, validate_prompt_input};
use std::io::{self, BufReader};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, RecvTimeoutError, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelperConfig {
    pub model_dir: PathBuf,
    pub threads: usize,
    pub idle_timeout: Duration,
}

impl HelperConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.model_dir.as_os_str().is_empty() {
            return Err("model directory must not be empty".to_string());
        }
        let maximum = snm_ai::max_configurable_threads();
        if !(1..=maximum).contains(&self.threads) {
            return Err(format!(
                "helper thread count must be between 1 and {maximum}, got {}",
                self.threads
            ));
        }
        if self.idle_timeout.is_zero() {
            return Err("idle timeout must be nonzero".to_string());
        }
        Ok(())
    }
}

pub struct HelperSession {
    config: HelperConfig,
    model: Option<CandleT5Engine>,
}

impl HelperSession {
    pub fn new(config: HelperConfig) -> Result<Self, String> {
        config.validate()?;
        Ok(Self {
            config,
            model: None,
        })
    }

    #[cfg(test)]
    pub fn model_loaded(&self) -> bool {
        self.model.is_some()
    }

    pub fn handle(&mut self, incoming: &Message) -> Vec<Message> {
        match incoming {
            Message::Rewrite(request) => vec![self.rewrite(request)],
            Message::Hello(_) | Message::Result(_) | Message::Error(_) => {
                vec![Message::error(
                    None,
                    ERROR_PROTOCOL,
                    format!(
                        "helpers do not accept inbound {} messages",
                        incoming.message_type()
                    ),
                )]
            }
        }
    }

    fn rewrite(&mut self, request: &snm_ai::protocol::Rewrite) -> Message {
        if request.masked_text.len() > MAX_MESSAGE_BYTES {
            return Message::error(
                Some(request.id),
                ERROR_PROTOCOL,
                "masked rewrite input exceeds the protocol size limit",
            );
        }
        if let Err(error) = ensure_prompt_version(&request.prompt_version)
            .and_then(|()| validate_prompt_input(&request.masked_text))
        {
            return Message::error(
                Some(request.id),
                snm_ai::protocol::ERROR_INPUT_REJECTED,
                error.to_string(),
            );
        }
        let started = Instant::now();
        if self.model.is_none() {
            let package = match inspect_model_package(&self.config.model_dir) {
                Ok(package) => package,
                Err(error) => {
                    return Message::error(Some(request.id), error.code(), error.message());
                }
            };
            match CandleT5Engine::load(&package) {
                Ok(engine) => self.model = Some(engine),
                Err(error) => {
                    return Message::error(Some(request.id), error.code(), error.message());
                }
            }
        }
        let requested_output_tokens = request
            .limits
            .max_output_tokens
            .map(|limit| limit as usize)
            .unwrap_or(MAX_OUTPUT_TOKENS)
            .min(MAX_OUTPUT_TOKENS);
        let engine = self
            .model
            .as_mut()
            .expect("engine was loaded or returned above");
        match engine.rewrite(
            &request.masked_text,
            &request.prompt_version,
            requested_output_tokens,
        ) {
            Ok(result) => Message::Result(snm_ai::protocol::RewriteResult {
                id: request.id,
                text: result.text,
                tokens: result.output_tokens,
                ms: started.elapsed().as_millis() as u64,
            }),
            Err(error) => Message::error(Some(request.id), error.code(), error.message()),
        }
    }
}

pub fn hello_message(isolation: &NetworkIsolationReport) -> Message {
    Message::Hello(Hello {
        version: version().to_string(),
        build_id: build_id(),
        protocol: PROTOCOL_VERSION,
        isolation: if isolation.enforced {
            isolation.mechanism.to_string()
        } else {
            "none".to_string()
        },
        isolation_detail: isolation.detail.clone(),
    })
}

enum InputEvent {
    Message(Message),
    ProtocolError(String),
    IoError(String),
}

fn input_reader_events() -> Receiver<InputEvent> {
    let (tx, rx) = sync_channel(4);
    thread::spawn(move || {
        let stdin = io::stdin();
        let mut reader = BufReader::new(stdin.lock());
        loop {
            match read_limited_line(&mut reader, MAX_MESSAGE_BYTES) {
                Ok(Some(line)) => {
                    let event = match snm_ai::protocol::parse_message(&line) {
                        Ok(message) => InputEvent::Message(message),
                        Err(error) => InputEvent::ProtocolError(error.to_string()),
                    };
                    if tx.send(event).is_err() {
                        return;
                    }
                }
                Ok(None) => {
                    // stdin is the parent-owned control pipe. When the parent
                    // exits, every write end disappears and this read reaches
                    // EOF even if no platform-specific parent-death API exists.
                    // Exiting directly also terminates an already-started
                    // rewrite rather than leaving an orphan helper behind.
                    std::process::exit(0);
                }
                Err(LineReadError::Oversized { limit }) => {
                    if tx
                        .send(InputEvent::ProtocolError(format!(
                            "input line exceeded the {limit}-byte protocol limit"
                        )))
                        .is_err()
                    {
                        return;
                    }
                }
                Err(error) => {
                    let _ = tx.send(InputEvent::IoError(error.to_string()));
                    return;
                }
            }
        }
    });
    rx
}

fn write_or_stop<W: io::Write>(writer: &mut W, message: &Message) -> io::Result<()> {
    write_message(writer, message)
}

/// Run the production stdin/stdout helper loop. The only file-like objects it
/// uses are the inherited stdin/stdout/stderr pipes plus read-only access to
/// direct children of the configured model package folder.
pub fn run_stdio_helper(config: HelperConfig) -> i32 {
    if let Err(error) = config.validate() {
        eprintln!("spacenetmon-ai configuration error: {error}");
        return 64;
    }
    if let Err(error) = lower_process_priority() {
        eprintln!("spacenetmon-ai warning: could not lower process priority: {error}");
    }
    let isolation = match apply_network_isolation() {
        Ok(report) => report,
        Err(error) => {
            eprintln!("spacenetmon-ai: {error}");
            return 65;
        }
    };
    if !isolation.enforced {
        eprintln!(
            "spacenetmon-ai: hard network sandbox unavailable; using audited no-network dependency boundary: {}",
            isolation.detail
        );
    }
    let mut session = match HelperSession::new(config.clone()) {
        Ok(session) => session,
        Err(error) => {
            eprintln!("spacenetmon-ai configuration error: {error}");
            return 64;
        }
    };
    let stdout = io::stdout();
    let mut output = stdout.lock();
    if write_or_stop(&mut output, &hello_message(&isolation)).is_err() {
        return 66;
    }
    let input_events = input_reader_events();
    loop {
        match input_events.recv_timeout(config.idle_timeout) {
            Ok(InputEvent::Message(message)) => {
                for response in session.handle(&message) {
                    if write_or_stop(&mut output, &response).is_err() {
                        return 66;
                    }
                }
            }
            Ok(InputEvent::ProtocolError(error)) => {
                let response = Message::error(None, ERROR_PROTOCOL, error);
                if write_or_stop(&mut output, &response).is_err() {
                    return 66;
                }
            }
            Ok(InputEvent::IoError(error)) => {
                eprintln!("spacenetmon-ai input error: {error}");
                return 67;
            }
            Err(RecvTimeoutError::Timeout) => {
                // Process exit is also the model unload: the candle engine is
                // owned only by this process and never crosses it.
                return 0;
            }
            Err(RecvTimeoutError::Disconnected) => return 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use snm_ai::protocol::{
        ERROR_INPUT_REJECTED, ERROR_MODEL_CORRUPT, ERROR_MODEL_MISSING, Rewrite, RewriteLimits,
    };
    use std::fs;
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let unique = format!(
                "snm-ai-test-{}-{}-{name}",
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

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn session(path: &Path) -> HelperSession {
        HelperSession::new(HelperConfig {
            model_dir: path.to_path_buf(),
            threads: 1,
            idle_timeout: Duration::from_secs(60),
        })
        .expect("valid helper session")
    }

    fn write_valid_auxiliary_files(path: &Path) {
        fs::write(
            path.join("config.json"),
            r#"{
                "vocab_size": 32128,
                "d_model": 512,
                "d_kv": 64,
                "d_ff": 1024,
                "num_layers": 8,
                "num_decoder_layers": 8,
                "num_heads": 6,
                "relative_attention_num_buckets": 32,
                "dropout_rate": 0.1,
                "layer_norm_epsilon": 1e-6,
                "initializer_factor": 1.0,
                "feed_forward_proj": "gated-gelu",
                "is_encoder_decoder": true,
                "use_cache": true,
                "pad_token_id": 0,
                "eos_token_id": 1,
                "decoder_start_token_id": 0,
                "tie_word_embeddings": false
            }"#,
        )
        .expect("config fixture is written");
        let model = tokenizers::models::unigram::Unigram::from(
            vec![("<unk>".to_string(), 0.0)],
            Some(0),
            true,
        )
        .expect("minimal tokenizer model is valid");
        let tokenizer = tokenizers::Tokenizer::new(model);
        tokenizer
            .save(path.join("tokenizer.json"), true)
            .expect("tokenizer fixture is written");
    }

    fn rewrite() -> Message {
        Message::Rewrite(Rewrite {
            id: 42,
            masked_text: "Safe masked text.".to_string(),
            prompt_version: "plain-v1".to_string(),
            limits: RewriteLimits::default(),
        })
    }

    #[test]
    fn missing_and_corrupt_model_placeholders_are_explicit_errors() {
        let temp = TempDir::new("missing");
        let missing_path = temp.path().join("absent");
        let mut missing = session(&missing_path);
        let responses = missing.handle(&rewrite());
        assert!(matches!(
            responses.first(),
            Some(Message::Error(error))
                if error.id == Some(42) && error.code == ERROR_MODEL_MISSING
        ));
        assert!(!missing.model_loaded());

        write_valid_auxiliary_files(temp.path());
        fs::write(temp.path().join("model.gguf"), b"bad!").expect("corrupt model is written");
        let mut corrupt = session(temp.path());
        let responses = corrupt.handle(&rewrite());
        assert!(matches!(
            responses.first(),
            Some(Message::Error(error))
                if error.id == Some(42) && error.code == ERROR_MODEL_CORRUPT
        ));
        assert!(!corrupt.model_loaded());
    }

    #[test]
    fn invalid_gguf_content_is_model_corrupt_and_not_cached() {
        let temp = TempDir::new("valid");
        write_valid_auxiliary_files(temp.path());
        fs::write(temp.path().join("model.gguf"), b"GGUFplaceholder").expect("model is written");
        let mut session = session(temp.path());
        let responses = session.handle(&rewrite());
        assert!(matches!(
            responses.first(),
            Some(Message::Error(error))
                if error.id == Some(42) && error.code == ERROR_MODEL_CORRUPT
        ));
        assert!(!session.model_loaded());
    }

    #[cfg(unix)]
    #[test]
    fn model_symlink_escape_is_rejected_as_corrupt() {
        let temp = TempDir::new("symlink-escape");
        fs::write(temp.path().join("outside.gguf"), b"GGUFoutside")
            .expect("outside file is written");
        let package = temp.path().join("package");
        fs::create_dir_all(&package).expect("package directory is created");
        std::os::unix::fs::symlink(temp.path().join("outside.gguf"), package.join("model.gguf"))
            .expect("model symlink is created");
        let mut session = session(&package);
        let responses = session.handle(&rewrite());
        assert!(matches!(
            responses.first(),
            Some(Message::Error(error))
                if error.id == Some(42)
                    && error.code == ERROR_MODEL_CORRUPT
                    && error.message.contains("outside the model package folder")
        ));
    }

    #[test]
    fn unsupported_prompt_is_input_rejected_before_model_loading() {
        let temp = TempDir::new("bad-prompt");
        let missing_path = temp.path().join("absent");
        let mut session = session(&missing_path);
        let Message::Rewrite(mut request) = rewrite() else {
            panic!("rewrite fixture type")
        };
        request.prompt_version = "other-v1".to_string();
        let responses = session.handle(&Message::Rewrite(request));
        assert!(matches!(
            responses.first(),
            Some(Message::Error(error))
                if error.id == Some(42) && error.code == ERROR_INPUT_REJECTED
        ));
        assert!(!session.model_loaded());
    }

    #[test]
    fn inappropriate_inbound_message_types_get_protocol_errors() {
        let temp = TempDir::new("types");
        let mut session = session(temp.path());
        for inbound in [
            Message::error(Some(1), ERROR_PROTOCOL, "wrong direction"),
            Message::Result(snm_ai::protocol::RewriteResult {
                id: 1,
                text: "wrong direction".to_string(),
                tokens: 0,
                ms: 0,
            }),
        ] {
            let responses = session.handle(&inbound);
            assert!(matches!(
                responses.first(),
                Some(Message::Error(error)) if error.code == ERROR_PROTOCOL
            ));
        }
    }
}
