use crate::state::{self, Actor};
use snm_core::{
    FirewallDaemonStatus, FirewallInputPolicy, FirewallRule, InboundService, RuleAction,
    RuleDirection,
};
use snm_fw::FirewallBackend;

const CONFIG_KEY: &str = "firewall_config_v1";
const PENDING_KEY: &str = "firewall_pending_apply_v1";
const SAFE_APPLY_MS: u64 = 30_000;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct FirewallConfigState {
    enabled: bool,
    #[serde(default)]
    input_policy: FirewallInputPolicy,
    #[serde(default)]
    rules: Vec<FirewallRule>,
    #[serde(default = "snm_core::inbound_service_presets")]
    services: Vec<InboundService>,
}

impl Default for FirewallConfigState {
    fn default() -> Self {
        Self {
            enabled: false,
            input_policy: FirewallInputPolicy::AllowAll,
            rules: Vec::new(),
            services: snm_core::inbound_service_presets(),
        }
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct PendingApply {
    previous: FirewallConfigState,
    rollback_unix_ms: u64,
}

trait FirewallExecutor: Send {
    fn apply(&mut self, config: &FirewallConfigState) -> Result<(), String>;
    fn clear(&mut self) -> Result<(), String>;
}

struct PlatformFirewallExecutor;

impl FirewallExecutor for PlatformFirewallExecutor {
    fn apply(&mut self, config: &FirewallConfigState) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            let script = snm_fw::linux::render_nftables_script_full(
                snm_fw::LINUX_NFT_TABLE,
                &config.rules,
                config.input_policy,
                &config.services,
            )?;
            return snm_fw::linux::LinuxNftablesFirewall::default().apply_script(&script);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = config;
            Err("firewall enforcement is not implemented on this platform yet".into())
        }
    }

    fn clear(&mut self) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        return snm_fw::linux::LinuxNftablesFirewall::default().clear_all();
        #[cfg(not(target_os = "linux"))]
        Ok(())
    }
}

fn firewall_rule_ports(rule: &FirewallRule) -> Vec<snm_core::PortRange> {
    let mut ports = rule.remote_ports.clone();
    if let Some(port) = rule.remote_port {
        if !ports
            .iter()
            .any(|range| range.start == port && range.end == port)
        {
            ports.push(snm_core::PortRange::single(port));
        }
    }
    ports
}

fn firewall_match_signature(rule: &FirewallRule) -> String {
    format!(
        "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
        rule.direction,
        rule.program,
        rule.remote_host,
        firewall_rule_ports(rule),
        rule.protocol.as_deref().unwrap_or("any"),
        rule.user,
        rule.interface
    )
}

fn firewall_directions_overlap(a: RuleDirection, b: RuleDirection) -> bool {
    a == b || a == RuleDirection::Both || b == RuleDirection::Both
}

fn firewall_optional_text_covers(outer: Option<&str>, inner: Option<&str>) -> bool {
    outer.is_none() || outer == inner
}

fn firewall_ports_cover(outer: &[snm_core::PortRange], inner: &[snm_core::PortRange]) -> bool {
    outer.is_empty()
        || (!inner.is_empty()
            && inner.iter().all(|inner_range| {
                outer.iter().any(|outer_range| {
                    inner_range.start >= outer_range.start && inner_range.end <= outer_range.end
                })
            }))
}

fn firewall_rule_covers(outer: &FirewallRule, inner: &FirewallRule) -> bool {
    firewall_directions_overlap(outer.direction, inner.direction)
        && outer.program == inner.program
        && firewall_optional_text_covers(outer.remote_host.as_deref(), inner.remote_host.as_deref())
        && firewall_optional_text_covers(outer.protocol.as_deref(), inner.protocol.as_deref())
        && firewall_optional_text_covers(outer.user.as_deref(), inner.user.as_deref())
        && firewall_optional_text_covers(outer.interface.as_deref(), inner.interface.as_deref())
        && firewall_ports_cover(&firewall_rule_ports(outer), &firewall_rule_ports(inner))
}

fn ordered_enabled_rules(rules: &[FirewallRule]) -> Vec<&FirewallRule> {
    rules
        .iter()
        .filter(|rule| rule.enabled && rule.priority == snm_core::RulePriority::High)
        .chain(
            rules
                .iter()
                .filter(|rule| rule.enabled && rule.priority != snm_core::RulePriority::High),
        )
        .collect()
}

fn firewall_rule_warnings(rules: &[FirewallRule]) -> Vec<String> {
    let ordered = ordered_enabled_rules(rules);
    let mut warnings = Vec::new();
    for (index, inner) in ordered.iter().enumerate() {
        for outer in &ordered[..index] {
            if outer != inner && firewall_rule_covers(outer, inner) {
                warnings.push(format!(
                    "rule {:?} is shadowed by earlier broader rule {:?}",
                    inner.id, outer.id
                ));
                break;
            }
        }
    }
    warnings
}

pub struct FirewallManager {
    config: FirewallConfigState,
    pending: Option<PendingApply>,
    active: bool,
    last_error: String,
    executor: Box<dyn FirewallExecutor>,
    #[cfg(target_os = "linux")]
    prompt_engine: Option<crate::firewall_prompt::FirewallPromptEngine>,
}

impl FirewallManager {
    pub fn load() -> Self {
        Self::load_with_executor(Box::new(PlatformFirewallExecutor))
    }

    fn load_with_executor(executor: Box<dyn FirewallExecutor>) -> Self {
        let config = state::read_setting(CONFIG_KEY)
            .ok()
            .flatten()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        let pending = state::read_setting(PENDING_KEY)
            .ok()
            .flatten()
            .and_then(|text| serde_json::from_str(&text).ok());
        let mut manager = Self {
            config,
            pending,
            active: false,
            last_error: String::new(),
            executor,
            #[cfg(target_os = "linux")]
            prompt_engine: None,
        };
        if manager.config.enabled {
            if let Err(e) = manager.apply_current() {
                manager.last_error = e;
            }
        }
        manager.tick();
        manager
    }

    fn validate(config: &FirewallConfigState) -> Result<(), String> {
        let mut ids = std::collections::HashSet::new();
        for rule in &config.rules {
            if rule.id.trim().is_empty() || rule.id.len() > 96 || !ids.insert(rule.id.clone()) {
                return Err(format!(
                    "invalid or duplicate firewall rule id {:?}",
                    rule.id
                ));
            }
        }
        let mut match_signatures = std::collections::HashMap::new();
        for rule in config.rules.iter().filter(|rule| rule.enabled) {
            let signature = firewall_match_signature(rule);
            if let Some(previous) = match_signatures.insert(signature, rule.id.clone()) {
                return Err(format!(
                    "duplicate or conflicting firewall rule match between {previous:?} and {:?}",
                    rule.id
                ));
            }
        }
        let mut service_ids = std::collections::HashSet::new();
        for service in &config.services {
            if service.id.trim().is_empty() || !service_ids.insert(service.id.clone()) {
                return Err(format!(
                    "invalid or duplicate inbound service id {:?}",
                    service.id
                ));
            }
        }
        #[cfg(target_os = "linux")]
        snm_fw::linux::render_nftables_script_full(
            snm_fw::LINUX_NFT_TABLE,
            &config.rules,
            config.input_policy,
            &config.services,
        )?;
        #[cfg(not(target_os = "linux"))]
        return Err("firewall enforcement is not implemented on this platform yet".into());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn wants_prompt_engine(&self) -> bool {
        self.config.enabled
            && self.config.rules.iter().any(|rule| {
                rule.enabled
                    && matches!(rule.action, RuleAction::Prompt)
                    && !matches!(rule.direction, RuleDirection::Inbound)
            })
    }

    #[cfg(target_os = "linux")]
    fn sync_prompt_engine(&mut self) -> Result<(), String> {
        if self.wants_prompt_engine() {
            if self.prompt_engine.is_none() {
                self.prompt_engine = Some(crate::firewall_prompt::FirewallPromptEngine::start()?);
            }
        } else if let Some(mut engine) = self.prompt_engine.take() {
            engine.shutdown();
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn sync_prompt_engine(&mut self) -> Result<(), String> {
        Ok(())
    }

    fn apply_current(&mut self) -> Result<(), String> {
        Self::validate(&self.config)?;
        return match self.executor.apply(&self.config) {
            Ok(()) => {
                if let Err(e) = self.sync_prompt_engine() {
                    let _ = self.executor.clear();
                    self.active = false;
                    self.last_error = e.clone();
                    return Err(e);
                }
                self.active = true;
                self.last_error.clear();
                Ok(())
            }
            Err(e) => {
                self.active = false;
                self.last_error = e.clone();
                Err(e)
            }
        };
    }

    fn persist(&self) -> Result<(), String> {
        let serialized = serde_json::to_string(&self.config).map_err(|e| e.to_string())?;
        state::write_setting(CONFIG_KEY, &serialized)
            .map_err(|e| format!("could not persist firewall configuration: {e}"))?;
        match &self.pending {
            Some(pending) => {
                let serialized = serde_json::to_string(pending).map_err(|e| e.to_string())?;
                state::write_setting(PENDING_KEY, &serialized)
                    .map_err(|e| format!("could not persist firewall rollback state: {e}"))?;
            }
            None => clear_pending_key()?,
        }
        Ok(())
    }

    fn requires_safe_apply(config: &FirewallConfigState) -> bool {
        config.input_policy != FirewallInputPolicy::AllowAll
            || config.rules.iter().any(|rule| {
                rule.enabled
                    && ((matches!(rule.action, RuleAction::Block | RuleAction::Reject)
                        && matches!(rule.direction, RuleDirection::Inbound | RuleDirection::Both))
                        || matches!(rule.action, RuleAction::Prompt))
            })
    }

    fn replace_config(
        &mut self,
        mut next: FirewallConfigState,
        actor: Actor,
        action: &str,
    ) -> Result<(), String> {
        Self::validate(&next)?;
        let previous = self.config.clone();
        let previous_pending = self.pending.clone();
        let was_enabled = previous.enabled;
        next.enabled = was_enabled;
        self.config = next;
        if was_enabled && Self::requires_safe_apply(&self.config) {
            let rollback_target = previous_pending
                .as_ref()
                .map(|pending| pending.previous.clone())
                .unwrap_or(previous.clone());
            self.pending = Some(PendingApply {
                previous: rollback_target,
                rollback_unix_ms: state::now_unix_ms() + SAFE_APPLY_MS,
            });
        } else {
            self.pending = None;
        }

        // Persist the rollback state before touching the kernel. If the disk
        // write fails, no restrictive ruleset has been installed yet; if the
        // daemon crashes after kernel application, restart recovery can still
        // roll the change back.
        if let Err(e) = self.persist() {
            self.config = previous;
            self.pending = previous_pending;
            return Err(e);
        }
        if was_enabled {
            if let Err(e) = self.apply_current() {
                self.config = previous.clone();
                self.pending = previous_pending;
                if let Err(pe) = self.persist() {
                    return Err(format!(
                        "{e}; additionally could not restore persisted firewall configuration: {pe}"
                    ));
                }
                return Err(e);
            }
        }
        state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            actor,
            action,
            if self.pending.is_some() {
                "pending_confirmation"
            } else {
                "applied"
            },
        )
        .map_err(|e| format!("could not audit firewall change: {e}"))?;
        Ok(())
    }

    pub fn set_rules(&mut self, rules: Vec<FirewallRule>, actor: Actor) -> Result<(), String> {
        let mut next = self.config.clone();
        next.rules = rules;
        self.replace_config(next, actor, "replace_firewall_rules")
    }

    pub fn set_input_policy(
        &mut self,
        policy: FirewallInputPolicy,
        actor: Actor,
    ) -> Result<(), String> {
        let mut next = self.config.clone();
        next.input_policy = policy;
        self.replace_config(next, actor, "set_firewall_input_policy")
    }

    pub fn set_inbound_services(
        &mut self,
        services: Vec<InboundService>,
        actor: Actor,
    ) -> Result<(), String> {
        let mut next = self.config.clone();
        next.services = services;
        self.replace_config(next, actor, "replace_firewall_inbound_services")
    }

    pub fn set_enabled(&mut self, enabled: bool, actor: Actor) -> Result<(), String> {
        let previous = self.config.clone();
        let previous_pending = self.pending.clone();
        self.config.enabled = enabled;
        if enabled {
            if Self::requires_safe_apply(&self.config) {
                let rollback_target = previous_pending
                    .as_ref()
                    .map(|pending| pending.previous.clone())
                    .unwrap_or(previous.clone());
                self.pending = Some(PendingApply {
                    previous: rollback_target,
                    rollback_unix_ms: state::now_unix_ms() + SAFE_APPLY_MS,
                });
            } else {
                self.pending = None;
            }
            if let Err(e) = self.persist() {
                self.config = previous;
                self.pending = previous_pending;
                return Err(e);
            }
            if let Err(e) = self.apply_current() {
                self.config = previous.clone();
                self.pending = previous_pending;
                if let Err(pe) = self.persist() {
                    return Err(format!(
                        "{e}; additionally could not restore persisted firewall configuration: {pe}"
                    ));
                }
                return Err(e);
            }
        } else {
            if let Err(e) = self.executor.clear() {
                self.config = previous;
                return Err(e);
            }
            #[cfg(target_os = "linux")]
            if let Some(mut engine) = self.prompt_engine.take() {
                engine.shutdown();
            }
            self.active = false;
            self.pending = None;
            self.persist()?;
        }
        state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            actor,
            "set_firewall_enabled",
            if enabled { "enabled" } else { "disabled" },
        )
        .map_err(|e| format!("could not audit firewall state: {e}"))?;
        Ok(())
    }

    pub fn confirm_apply(&mut self, actor: Actor) -> Result<(), String> {
        if self.pending.is_none() {
            return Err("no firewall safe-apply confirmation is pending".into());
        }
        self.pending = None;
        self.persist()?;
        state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            actor,
            "confirm_firewall_apply",
            "confirmed",
        )
        .map_err(|e| format!("could not audit firewall confirmation: {e}"))?;
        Ok(())
    }

    pub fn tick(&mut self) {
        let expired = self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.rollback_unix_ms <= state::now_unix_ms());
        if !expired {
            return;
        }
        let Some(pending) = self.pending.take() else {
            return;
        };
        self.config = pending.previous;
        if self.config.enabled {
            if let Err(e) = self.apply_current() {
                self.last_error = format!("firewall rollback applied with error: {e}");
            }
        } else {
            #[cfg(target_os = "linux")]
            if let Some(mut engine) = self.prompt_engine.take() {
                engine.shutdown();
            }
            self.active = false;
            if let Err(e) = self.executor.clear() {
                self.last_error = format!("firewall rollback cleanup failed: {e}");
            }
        }
        if let Err(e) = self.persist() {
            self.last_error = format!("firewall rollback persistence failed: {e}");
        }
        let _ = state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            state::local_cli_actor(),
            "firewall_safe_apply_rollback",
            "automatic_timeout",
        );
    }

    pub fn recovery_disable(&mut self) -> Result<(), String> {
        self.config.enabled = false;
        self.pending = None;
        #[cfg(target_os = "linux")]
        if let Some(mut engine) = self.prompt_engine.take() {
            engine.shutdown();
        }
        self.active = false;
        self.persist().map_err(|e| e.to_string())
    }

    pub fn prompts(&self) -> Vec<snm_core::FirewallPrompt> {
        #[cfg(target_os = "linux")]
        if let Some(engine) = &self.prompt_engine {
            return engine.list();
        }
        Vec::new()
    }

    pub fn decide_prompt(
        &mut self,
        id: String,
        decision: snm_core::FirewallPromptDecision,
        actor: Actor,
    ) -> Result<(), String> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (id, decision, actor);
            return Err("firewall prompts are not implemented on this platform".into());
        }
        #[cfg(target_os = "linux")]
        {
            let Some(engine) = &self.prompt_engine else {
                return Err("firewall prompt engine is not active".into());
            };
            let prompt = engine
                .get_prompt(&id)
                .ok_or_else(|| "firewall prompt no longer exists or has timed out".to_string())?;
            if matches!(
                decision,
                snm_core::FirewallPromptDecision::AllowPermanent
                    | snm_core::FirewallPromptDecision::BlockPermanent
            ) {
                let action = if matches!(decision, snm_core::FirewallPromptDecision::AllowPermanent)
                {
                    RuleAction::Allow
                } else {
                    RuleAction::Block
                };
                let mut rules = self.config.rules.clone();
                let now = state::now_unix_ms();
                let process = prompt
                    .process_path
                    .as_deref()
                    .unwrap_or(&prompt.process_name);
                rules.push(FirewallRule {
                    id: format!("prompt-{now:x}"),
                    enabled: true,
                    action,
                    direction: RuleDirection::Outbound,
                    program: None,
                    program_sha256: None,
                    remote_host: Some(prompt.destination.clone()),
                    remote_port: None,
                    remote_ports: prompt
                        .destination_port
                        .map(snm_core::PortRange::single)
                        .into_iter()
                        .collect(),
                    protocol: matches!(prompt.protocol.as_str(), "tcp" | "udp")
                        .then_some(prompt.protocol.clone()),
                    user: None,
                    interface: None,
                    lifetime: snm_core::RuleLifetime::Permanent,
                    priority: snm_core::RulePriority::Normal,
                    group: "Uncategorized".into(),
                    note: format!(
                        "Created from a connection prompt for {process}; destination-scoped until per-application enforcement lands"
                    ),
                    created_unix_ms: now,
                    hit_count: 0,
                    last_hit_unix_ms: 0,
                });
                self.set_rules(rules, actor)?;
            }
            let Some(engine) = &self.prompt_engine else {
                return Err("firewall prompt engine is not active".into());
            };
            return engine.decide(&id, decision).map(|_| ());
        }
    }

    pub fn status(&self) -> FirewallDaemonStatus {
        let remaining = self
            .pending
            .as_ref()
            .map(|pending| {
                pending
                    .rollback_unix_ms
                    .saturating_sub(state::now_unix_ms())
                    / 1000
            })
            .unwrap_or(0);
        FirewallDaemonStatus {
            enabled: self.config.enabled,
            active: self.active,
            backend: if cfg!(target_os = "linux") {
                "linux-nftables".into()
            } else {
                "unsupported".into()
            },
            input_policy: self.config.input_policy.as_str().into(),
            rule_count: self.config.rules.len(),
            inbound_service_count: self
                .config
                .services
                .iter()
                .filter(|service| service.enabled)
                .count(),
            inbound_services: self.config.services.clone(),
            rules: self.config.rules.clone(),
            pending_confirmation: self.pending.is_some(),
            pending_seconds_remaining: remaining,
            last_error: self.last_error.clone(),
            warnings: {
                let mut warnings = firewall_rule_warnings(&self.config.rules);
                #[cfg(target_os = "linux")]
                if let Some(engine) = &self.prompt_engine {
                    let overflow = engine.overflow_count();
                    if overflow > 0 {
                        warnings.push(format!(
                            "{overflow} connection(s) were blocked because the firewall prompt queue was full"
                        ));
                    }
                }
                warnings
            },
        }
    }
}

fn clear_pending_key() -> Result<(), String> {
    state::write_setting(PENDING_KEY, "").map_err(|e| e.to_string())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct FakeExecutor {
        calls: Arc<Mutex<Vec<String>>>,
    }

    impl FirewallExecutor for FakeExecutor {
        fn apply(&mut self, _config: &FirewallConfigState) -> Result<(), String> {
            self.calls.lock().unwrap().push("apply".into());
            Ok(())
        }

        fn clear(&mut self) -> Result<(), String> {
            self.calls.lock().unwrap().push("clear".into());
            Ok(())
        }
    }

    #[test]
    fn safe_apply_rolls_back_expired_changes_and_confirm_keeps_them() {
        let dir = std::env::temp_dir().join(format!(
            "snm-firewall-manager-test-{}-{}",
            std::process::id(),
            state::now_unix_ms()
        ));
        unsafe { std::env::set_var("SNM_DAEMON_STATE_DIR", &dir) };
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut manager = FirewallManager::load_with_executor(Box::new(FakeExecutor {
            calls: Arc::clone(&calls),
        }));
        let actor = state::local_cli_actor();

        manager
            .set_input_policy(FirewallInputPolicy::Drop, actor.clone())
            .unwrap();
        assert!(!manager.status().pending_confirmation);
        manager.set_enabled(true, actor.clone()).unwrap();
        let status = manager.status();
        assert!(status.enabled);
        assert!(status.active);
        assert!(status.pending_confirmation);
        assert!(status.pending_seconds_remaining <= 30);

        manager
            .pending
            .as_mut()
            .expect("pending rollback")
            .rollback_unix_ms = state::now_unix_ms() - 1;
        manager.tick();
        let status = manager.status();
        assert!(!status.enabled);
        assert!(!status.active);
        assert!(!status.pending_confirmation);
        assert_eq!(calls.lock().unwrap().as_slice(), &["apply", "clear"]);

        manager.set_enabled(true, actor.clone()).unwrap();
        assert!(manager.status().pending_confirmation);
        manager.confirm_apply(actor).unwrap();
        assert!(!manager.status().pending_confirmation);
        assert!(manager.status().enabled);
        assert!(manager.status().active);

        let _ = std::fs::remove_dir_all(dir);
    }
    #[test]
    fn duplicate_matches_are_rejected_and_shadowing_is_warned() {
        let broad = FirewallRule {
            id: "broad".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            protocol: Some("tcp".into()),
            ..Default::default()
        };
        let mut narrow = FirewallRule {
            id: "narrow".into(),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Outbound,
            remote_host: Some("192.0.2.10".into()),
            remote_ports: vec![snm_core::PortRange::single(443)],
            protocol: Some("tcp".into()),
            ..Default::default()
        };
        assert_eq!(
            firewall_rule_warnings(&[broad.clone(), narrow.clone()]).len(),
            1
        );
        narrow.remote_host = None;
        narrow.remote_ports.clear();
        let config = FirewallConfigState {
            enabled: false,
            input_policy: FirewallInputPolicy::AllowAll,
            rules: vec![broad, narrow],
            services: Vec::new(),
        };
        let error = FirewallManager::validate(&config).unwrap_err();
        assert!(error.contains("duplicate or conflicting"));
    }
}
