use snm_ai::client::{AssistantHelperClient, HelperClientConfig, HelperClientError};
use snm_ai::protocol::{
    ERROR_INPUT_REJECTED, ERROR_MODEL_CORRUPT, ERROR_MODEL_MISSING, ERROR_PROTOCOL,
    MAX_MESSAGE_BYTES, Message, parse_message, read_limited_line,
};
use std::fs;
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn helper_bin() -> &'static str {
    env!("CARGO_BIN_EXE_spacenetmon-ai")
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let unique = format!(
            "snm-ai-integration-{}-{}-{name}",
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

fn write_structural_model(model_dir: &Path) {
    fs::create_dir_all(model_dir).expect("model directory is created");
    fs::write(model_dir.join("model.gguf"), b"GGUFplaceholder")
        .expect("structural placeholder model is written");
    fs::write(
        model_dir.join("tokenizer.json"),
        br#"{"model":{"type":"Unigram"}}"#,
    )
    .expect("structural placeholder tokenizer is written");
    fs::write(
        model_dir.join("config.json"),
        br#"{"architectures":["T5ForConditionalGeneration"]}"#,
    )
    .expect("structural placeholder config is written");
}

fn client_for(model_dir: &Path, idle_seconds: u64) -> AssistantHelperClient {
    AssistantHelperClient::new(HelperClientConfig::for_current_build(
        PathBuf::from(helper_bin()),
        model_dir.to_path_buf(),
        1,
        Duration::from_secs(idle_seconds),
    ))
    .expect("client configuration is valid")
}

fn helper_error_id(error: &HelperClientError) -> Option<&str> {
    match error {
        HelperClientError::HelperReported { code, .. }
        | HelperClientError::ModelUnavailable { code, .. } => Some(code.as_str()),
        _ => None,
    }
}

fn wait_for_exit(child: &mut Child, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    matches!(child.try_wait(), Ok(Some(_)))
}

fn stdout_lines(child: &mut Child) -> Receiver<Vec<u8>> {
    let stdout = child.stdout.take().expect("stdout pipe");
    let (tx, rx) = channel();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        while let Ok(Some(line)) = read_limited_line(&mut reader, MAX_MESSAGE_BYTES) {
            if tx.send(line).is_err() {
                return;
            }
        }
    });
    rx
}

#[test]
fn helper_survives_malformed_unknown_and_oversized_input_with_protocol_errors() {
    let temp = TempDir::new("protocol");
    let mut child = Command::new(helper_bin())
        .arg("--model-dir")
        .arg(temp.path())
        .arg("--threads")
        .arg("1")
        .arg("--idle-timeout-seconds")
        .arg("30")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("helper starts");
    let lines = stdout_lines(&mut child);
    let hello = lines
        .recv_timeout(Duration::from_secs(3))
        .expect("hello arrives");
    assert!(matches!(parse_message(&hello), Ok(Message::Hello(_))));

    let stdin = child.stdin.as_mut().expect("stdin pipe");
    stdin
        .write_all(b"not json\n")
        .expect("malformed input writes");
    let malformed = lines
        .recv_timeout(Duration::from_secs(3))
        .expect("malformed input error arrives");
    assert!(matches!(
        parse_message(&malformed),
        Ok(Message::Error(error)) if error.code == ERROR_PROTOCOL
    ));

    stdin
        .write_all(br#"{"type":"mystery","id":1}"#.as_slice())
        .expect("unknown input writes");
    stdin.write_all(b"\n").expect("newline writes");
    let unknown = lines
        .recv_timeout(Duration::from_secs(3))
        .expect("unknown-type error arrives");
    assert!(matches!(
        parse_message(&unknown),
        Ok(Message::Error(error)) if error.code == ERROR_PROTOCOL && error.message.contains("unknown protocol message type")
    ));

    let oversized = vec![b'x'; MAX_MESSAGE_BYTES + 32];
    stdin.write_all(&oversized).expect("oversized input writes");
    stdin.write_all(b"\n").expect("oversized newline writes");
    let too_large = lines
        .recv_timeout(Duration::from_secs(3))
        .expect("oversized-input error arrives");
    assert!(matches!(
        parse_message(&too_large),
        Ok(Message::Error(error)) if error.code == ERROR_PROTOCOL && error.message.contains("byte protocol limit")
    ));

    stdin
        .write_all(br#"{"type":"rewrite","id":9,"masked_text":"safe","prompt_version":"plain-v1","limits":{}}"#.as_slice())
        .expect("valid rewrite writes");
    stdin.write_all(b"\n").expect("rewrite newline writes");
    let rewrite_response = lines
        .recv_timeout(Duration::from_secs(3))
        .expect("rewrite response arrives");
    assert!(matches!(
        parse_message(&rewrite_response),
        Ok(Message::Error(error)) if error.id == Some(9) && error.code == ERROR_MODEL_MISSING
    ));

    stdin
        .write_all(br#"{"type":"rewrite","id":10,"masked_text":"safe","prompt_version":"other-v1","limits":{}}"#.as_slice())
        .expect("unsupported-version rewrite writes");
    stdin
        .write_all(
            b"
",
        )
        .expect("rewrite newline writes");
    let rejected = lines
        .recv_timeout(Duration::from_secs(3))
        .expect("input rejection arrives");
    assert!(matches!(
        parse_message(&rejected),
        Ok(Message::Error(error)) if error.id == Some(10) && error.code == ERROR_INPUT_REJECTED
    ));

    drop(child.stdin.take());
    assert!(
        wait_for_exit(&mut child, Duration::from_secs(3)),
        "helper exits when stdin closes"
    );
}

#[test]
fn client_reports_missing_and_corrupt_model_packages() {
    let temp = TempDir::new("models");
    let missing_dir = temp.path().join("missing");
    let mut missing = client_for(&missing_dir, 30);
    let error = missing
        .rewrite("safe masked text", "plain-v1")
        .expect_err("missing model is reported");
    assert_eq!(helper_error_id(&error), Some(ERROR_MODEL_MISSING));
    assert!(
        missing.helper_process_id().is_none(),
        "missing model packages are rejected before helper spawn"
    );

    let corrupt_dir = temp.path().join("corrupt");
    fs::create_dir_all(&corrupt_dir).expect("corrupt directory is created");
    fs::write(corrupt_dir.join("model.gguf"), b"bad!").expect("corrupt model is written");
    fs::write(corrupt_dir.join("tokenizer.json"), b"{}").expect("tokenizer file is written");
    fs::write(corrupt_dir.join("config.json"), b"{}").expect("config file is written");
    let mut corrupt = client_for(&corrupt_dir, 30);
    let error = corrupt
        .rewrite("safe masked text", "plain-v1")
        .expect_err("corrupt model is reported");
    assert_eq!(helper_error_id(&error), Some(ERROR_MODEL_CORRUPT));
    assert!(
        corrupt.helper_process_id().is_none(),
        "corrupt model packages are rejected before helper spawn"
    );

    let structural_dir = temp.path().join("structural");
    write_structural_model(&structural_dir);
    let mut structural = client_for(&structural_dir, 30);
    let error = structural
        .rewrite("safe masked text", "plain-v1")
        .expect_err("invalid quantized GGUF content is reported");
    assert_eq!(helper_error_id(&error), Some(ERROR_MODEL_CORRUPT));
}

#[test]
fn helper_exits_after_configured_idle_timeout() {
    let temp = TempDir::new("idle");
    write_structural_model(temp.path());
    let mut client = client_for(temp.path(), 1);
    client.start().expect("helper starts lazily");
    assert!(client.helper_process_id().is_some());
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline && !client.process_exited() {
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        client.process_exited(),
        "helper exits after one idle second"
    );
}

#[cfg(unix)]
#[test]
fn killed_helper_is_contained_and_next_request_can_restart() {
    let temp = TempDir::new("killed");
    write_structural_model(temp.path());
    let mut client = client_for(temp.path(), 30);
    client.start().expect("helper starts");
    let pid = client.helper_process_id().expect("helper pid is available");
    unsafe {
        assert_eq!(libc::kill(pid as libc::pid_t, libc::SIGKILL), 0);
    }
    let error = client
        .rewrite("safe masked text", "plain-v1")
        .expect_err("killed helper does not succeed");
    assert!(matches!(
        error,
        HelperClientError::ProcessEnded | HelperClientError::Io(_) | HelperClientError::Protocol(_)
    ));
    assert_eq!(client.failure_streak(), 1);

    let recovered = client.rewrite("safe masked text", "plain-v1");
    assert!(
        matches!(
            recovered,
            Err(HelperClientError::HelperReported { ref code, .. })
                if code == ERROR_MODEL_CORRUPT
        ),
        "a later lazy request starts a fresh helper: {recovered:?}"
    );
}

#[cfg(unix)]
#[test]
fn parent_process_exit_terminates_helper() {
    if std::env::var_os("SNM_AI_TEST_PARENT_MODE").is_some() {
        let output = std::env::var("SNM_AI_TEST_PID_FILE").expect("pid file path");
        let child = Command::new(helper_bin())
            .arg("--model-dir")
            .arg(std::env::var("SNM_AI_TEST_MODEL_DIR").expect("model dir"))
            .arg("--threads")
            .arg("1")
            .arg("--idle-timeout-seconds")
            .arg("300")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("helper starts in short-lived parent");
        fs::write(output, child.id().to_string()).expect("helper pid is written");
        std::process::exit(0);
    }

    let temp = TempDir::new("parent-exit");
    let pid_file = temp.path().join("helper.pid");
    let current = std::env::current_exe().expect("current test executable");
    let mut parent = Command::new(current)
        .arg("parent_process_exit_terminates_helper")
        .arg("--exact")
        .arg("--test-threads=1")
        .env("SNM_AI_TEST_PARENT_MODE", "1")
        .env("SNM_AI_TEST_PID_FILE", &pid_file)
        .env("SNM_AI_TEST_MODEL_DIR", temp.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("short-lived parent starts");

    let deadline = Instant::now() + Duration::from_secs(4);
    while !pid_file.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(pid_file.exists(), "short-lived parent wrote helper pid");
    let pid: libc::pid_t = fs::read_to_string(&pid_file)
        .expect("pid file reads")
        .trim()
        .parse()
        .expect("pid is numeric");
    let _ = wait_for_exit(&mut parent, Duration::from_secs(3));

    let deadline = Instant::now() + Duration::from_secs(4);
    let mut gone = false;
    while Instant::now() < deadline {
        let result = unsafe { libc::kill(pid, 0) };
        if result != 0 {
            gone = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    if !gone {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }
    assert!(
        gone,
        "helper exits after its parent closes the inherited stdin pipe"
    );
}

#[cfg(unix)]
#[test]
fn client_refuses_mismatched_helper_build_id() {
    let temp = TempDir::new("mismatch");
    write_structural_model(temp.path());
    let script = temp.path().join("fake-helper.sh");
    let version = snm_ai::version();
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nprintf '%s\\n' '{{\"type\":\"hello\",\"version\":\"{version}\",\"build_id\":\"definitely-other-build\",\"protocol\":1}}'\ncat >/dev/null\n"
        ),
    )
    .expect("fake helper is written");
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))
        .expect("fake helper is executable");
    let mut config = HelperClientConfig::for_current_build(
        script,
        temp.path().to_path_buf(),
        1,
        Duration::from_secs(30),
    );
    config.expected_build_id = snm_ai::build_id();
    let mut client = AssistantHelperClient::new(config).expect("client config is valid");
    assert!(matches!(
        client.start(),
        Err(HelperClientError::VersionMismatch { .. })
    ));
}
