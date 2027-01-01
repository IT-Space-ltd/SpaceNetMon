//! COV06 lightweight Gherkin-mapped firewall prompt behaviour tests.
//! Kernel packet holding is covered separately by the environment-gated netns
//! integration test; these always-runnable scenarios exercise the production
//! decision-to-policy mapping shared by the daemon.

#[path = "../../../tests/support/gherkin.rs"]
mod gherkin;

use snm_core::{
    FirewallPrompt, FirewallPromptDecision, PromptDestinationScope, PromptDuration,
    PromptPortScope, RuleAction, RuleDirection, RuleLifetime,
};
use snm_ipc::{IpcCommand, IpcResult};

const FILE: &str = "tests/features/firewall_prompts.feature";

fn scenario(name: &str) {
    let scenario = gherkin::scenario(FILE, name);
    assert!(scenario.steps.len() >= 3);
}

struct TestDaemon {
    child: std::process::Child,
    namespace: String,
    state_dir: std::path::PathBuf,
    ipc_dir: std::path::PathBuf,
}

impl TestDaemon {
    fn start() -> Self {
        let unique = format!(
            "snm-cov06-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock before epoch")
                .as_nanos()
        );
        let state_dir = std::env::temp_dir().join(format!("{unique}-state"));
        let ipc_dir = std::env::temp_dir().join(format!("{unique}-ipc"));
        let child = std::process::Command::new(env!("CARGO_BIN_EXE_spacenetmond"))
            .arg("run")
            .env("SNM_IPC_NAMESPACE", &unique)
            .env("SNM_IPC_DIR", &ipc_dir)
            .env("SNM_DAEMON_STATE_DIR", &state_dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn isolated test daemon");
        let mut daemon = Self {
            child,
            namespace: unique,
            state_dir,
            ipc_dir,
        };
        daemon.wait_for_ipc();
        daemon
    }

    fn wait_for_ipc(&mut self) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while std::time::Instant::now() < deadline {
            if let Ok(IpcResult::HelloOk { .. }) = snm_ipc::request_with_namespace(
                &self.namespace,
                IpcCommand::Hello {
                    client: "cov06-behaviour".into(),
                },
            ) {
                return;
            }
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                panic!("isolated test daemon exited before IPC became ready");
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("isolated test daemon IPC did not become ready");
    }
}

impl Drop for TestDaemon {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = snm_ipc::request_with_namespace(&self.namespace, IpcCommand::Shutdown);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while std::time::Instant::now() < deadline {
                if matches!(self.child.try_wait(), Ok(Some(_))) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        }
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.state_dir);
        let _ = std::fs::remove_dir_all(&self.ipc_dir);
    }
}

fn prompt() -> FirewallPrompt {
    FirewallPrompt {
        id: "prompt-1".into(),
        flow_key: "ip4:6:192.168.1.20:51000->192.0.2.44:443".into(),
        process_name: "example-browser".into(),
        pid: Some(4242),
        parent_name: Some("init".into()),
        process_path: Some("/usr/bin/example-browser".into()),
        process_sha256: Some("abc123".into()),
        process_script_path: None,
        process_script_sha256: None,
        user: Some("person".into()),
        destination: "cdn.service.example".into(),
        destination_port: Some(443),
        protocol: "tcp".into(),
        interface: Some("wlan0".into()),
        created_unix_ms: 1_700_000_000,
        expires_unix_ms: 1_700_000_030,
        detail: "Outbound TCP connection".into(),
    }
}

#[test]
fn feature_file_matches_registered_scenarios() {
    gherkin::assert_exact_scenarios(
        FILE,
        &[
            "A one-time allow decision remains temporary",
            "A permanent allow decision becomes a scoped allow rule",
            "A permanent deny decision becomes a scoped deny rule",
            "An answer for a prompt that is no longer waiting is rejected",
        ],
    );
}

#[test]
fn a_one_time_allow_decision_remains_temporary() {
    const NAME: &str = "A one-time allow decision remains temporary";
    scenario(NAME);

    let decision = FirewallPromptDecision::once(true);
    assert_eq!(decision.duration, PromptDuration::Once);
    assert!(
        snm_core::firewall_prompt_persistent_rule(&prompt(), &decision, 1_700_000_001).is_none(),
        "a one-time prompt answer must not silently become durable policy"
    );
}

#[test]
fn a_permanent_allow_decision_becomes_a_scoped_allow_rule() {
    const NAME: &str = "A permanent allow decision becomes a scoped allow rule";
    scenario(NAME);

    let decision = FirewallPromptDecision {
        allow: true,
        duration: PromptDuration::Forever,
        destination_scope: PromptDestinationScope::WholeDomain,
        port_scope: PromptPortScope::ThisPort,
        group: "User rules".into(),
    };
    let now = 1_700_000_001_u64;
    let rule = snm_core::firewall_prompt_persistent_rule(&prompt(), &decision, now)
        .expect("forever decisions produce durable policy");
    assert_eq!(rule.id, format!("prompt-prompt-1-{now:x}"));
    assert_eq!(rule.action, RuleAction::Allow);
    assert_eq!(rule.direction, RuleDirection::Outbound);
    assert_eq!(rule.lifetime, RuleLifetime::Permanent);
    assert_eq!(rule.program.as_deref(), Some("/usr/bin/example-browser"));
    assert_eq!(rule.program_sha256.as_deref(), Some("abc123"));
    assert_eq!(rule.remote_host.as_deref(), Some("*.service.example"));
    assert_eq!(rule.remote_ports.len(), 1);
    assert_eq!(rule.remote_ports[0].start, 443);
    assert_eq!(rule.remote_ports[0].end, 443);
    assert_eq!(rule.protocol.as_deref(), Some("tcp"));
    assert_eq!(rule.group, "User rules");
    assert_eq!(rule.created_unix_ms, now);
    assert!(rule.note.contains("pinned observed executable"));
}

#[test]
fn a_permanent_deny_decision_becomes_a_scoped_deny_rule() {
    const NAME: &str = "A permanent deny decision becomes a scoped deny rule";
    scenario(NAME);

    let decision = FirewallPromptDecision {
        allow: false,
        duration: PromptDuration::Forever,
        destination_scope: PromptDestinationScope::ThisHost,
        port_scope: PromptPortScope::AnyPort,
        group: "User rules".into(),
    };
    let now = 1_700_000_002_u64;
    let rule = snm_core::firewall_prompt_persistent_rule(&prompt(), &decision, now)
        .expect("forever decisions produce durable policy");
    assert_eq!(rule.action, RuleAction::Block);
    assert_eq!(rule.direction, RuleDirection::Outbound);
    assert_eq!(rule.lifetime, RuleLifetime::Permanent);
    assert_eq!(rule.program.as_deref(), Some("/usr/bin/example-browser"));
    assert_eq!(rule.remote_host.as_deref(), Some("cdn.service.example"));
    assert!(rule.remote_ports.is_empty());
    assert_eq!(rule.protocol.as_deref(), Some("tcp"));
}

#[test]
fn an_answer_for_a_prompt_that_is_no_longer_waiting_is_rejected() {
    const NAME: &str = "An answer for a prompt that is no longer waiting is rejected";
    scenario(NAME);

    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();
    let prompts = snm_ipc::request_with_namespace(namespace, IpcCommand::FirewallPrompts)
        .expect("firewall prompt list response");
    let IpcResult::FirewallPrompts { prompts } = prompts else {
        panic!("unexpected prompt list response: {prompts:?}");
    };
    assert!(prompts.is_empty());
    let missing = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::DecideFirewallPrompt {
            id: "missing-prompt".into(),
            decision: FirewallPromptDecision {
                allow: true,
                duration: PromptDuration::Forever,
                ..FirewallPromptDecision::default()
            },
        },
    )
    .expect("missing prompt decision response");
    assert!(
        matches!(missing, IpcResult::Error { .. }),
        "unknown prompt answers must be rejected: {missing:?}"
    );

    let after = snm_ipc::request_with_namespace(namespace, IpcCommand::FirewallStatus)
        .expect("final firewall status");
    let IpcResult::FirewallStatus(after) = after else {
        panic!("unexpected final firewall status: {after:?}");
    };
    assert!(
        !after
            .rules
            .iter()
            .any(|rule| rule.id.contains("missing-prompt")),
        "the rejected answer must not create a durable rule: {:?}",
        after.rules
    );
}
