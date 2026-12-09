use crate::state::{self, Actor};
use snm_core::filter::{
    CompiledDomainIndex, DomainDecision, DomainFilterRule, DomainPatternKind, FilterRuleAction,
    FilterRuleOrigin, normalize_query_name, parse_filter_list,
};
use snm_core::{
    AdblockListInfo, AdblockQueryLogEntry, AdblockStats, AdblockStatus, DomainTestResult,
};
use snm_dns::resolver::{DnsResolverConfig, FilterRuntime, ResolverHandle, start_resolver};
use std::io;

const PERSONAL_ALLOW_KEY: &str = "adblock_personal_allow";
const PERSONAL_BLOCK_KEY: &str = "adblock_personal_block";
const ENABLED_KEY: &str = "adblock_enabled";
const RESOLVER_CONFIG_KEY: &str = "adblock_resolver_config";

pub struct AdblockManager {
    runtime: FilterRuntime,
    enabled: bool,
    resolver_config: DnsResolverConfig,
    resolver: Option<ResolverHandle>,
    last_error: Option<String>,
    lists: Vec<AdblockListInfo>,
    network_rule_count: usize,
    unsupported_lines: u32,
}

impl AdblockManager {
    pub fn load() -> Self {
        let enabled = state::read_setting(ENABLED_KEY)
            .ok()
            .flatten()
            .is_some_and(|v| v == "true");
        let resolver_config = state::read_setting(RESOLVER_CONFIG_KEY)
            .ok()
            .flatten()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        let mut manager = Self {
            runtime: FilterRuntime::default(),
            enabled,
            resolver_config,
            resolver: None,
            last_error: None,
            lists: Vec::new(),
            network_rule_count: 0,
            unsupported_lines: 0,
        };
        if let Err(e) = manager.reload_rules() {
            manager.last_error = Some(format!("could not load adblock rules: {e}"));
        }
        if enabled {
            manager.start_resolver();
        }
        manager
    }

    pub fn shutdown(&mut self) {
        if let Some(handle) = self.resolver.take() {
            handle.shutdown();
        }
    }

    fn start_resolver(&mut self) {
        self.shutdown();
        match start_resolver(self.resolver_config.clone(), self.runtime.clone()) {
            Ok(handle) => {
                self.resolver = Some(handle);
                self.last_error = None;
            }
            Err(e) => {
                self.last_error = Some(e);
            }
        }
    }

    fn compile_persisted_rules(
        &self,
    ) -> io::Result<(CompiledDomainIndex, Vec<AdblockListInfo>, usize, u32)> {
        let mut all_rules = safety_rules();
        let mut list_infos = Vec::new();
        let mut network_rule_count = 0usize;
        let mut unsupported_lines = 0u32;

        for (list_id, metadata, content) in state::adblock_lists()? {
            let parsed = parse_filter_list(&content, list_id, FilterRuleOrigin::Subscription);
            network_rule_count += parsed.network_rules.len();
            unsupported_lines += parsed.unsupported_lines;
            let mut info =
                serde_json::from_str::<AdblockListInfo>(&metadata).unwrap_or_else(|_| {
                    AdblockListInfo {
                        list_id,
                        name: format!("List {list_id}"),
                        license: "unknown".into(),
                        url: None,
                        domain_rules: 0,
                        network_rules: 0,
                        unsupported_lines: 0,
                        updated_unix_ms: state::now_unix_ms(),
                    }
                });
            info.domain_rules = parsed.domain_rules.len() as u32;
            info.network_rules = parsed.network_rules.len() as u32;
            info.unsupported_lines = parsed.unsupported_lines;
            list_infos.push(info);
            all_rules.extend(parsed.domain_rules);
        }

        for (key, allow) in [(PERSONAL_ALLOW_KEY, true), (PERSONAL_BLOCK_KEY, false)] {
            if let Some(content) = state::read_setting(key)? {
                let mut parsed = parse_filter_list(&content, 0, FilterRuleOrigin::Personal);
                for rule in &mut parsed.domain_rules {
                    rule.action = if allow {
                        FilterRuleAction::Allow
                    } else {
                        FilterRuleAction::Block
                    };
                }
                network_rule_count += parsed.network_rules.len();
                unsupported_lines += parsed.unsupported_lines;
                all_rules.extend(parsed.domain_rules);
            }
        }

        Ok((
            CompiledDomainIndex::compile(&all_rules),
            list_infos,
            network_rule_count,
            unsupported_lines,
        ))
    }

    fn reload_rules(&mut self) -> io::Result<()> {
        let (index, lists, network_count, unsupported) = self.compile_persisted_rules()?;
        self.runtime.replace_index(index);
        self.lists = lists;
        self.network_rule_count = network_count;
        self.unsupported_lines = unsupported;
        Ok(())
    }

    pub fn recovery_disable(&mut self) -> Result<(), String> {
        state::write_setting(ENABLED_KEY, "false").map_err(|e| e.to_string())?;
        self.enabled = false;
        self.shutdown();
        Ok(())
    }

    pub fn set_enabled(&mut self, enabled: bool, actor: Actor) -> Result<(), String> {
        state::write_setting(ENABLED_KEY, if enabled { "true" } else { "false" })
            .map_err(|e| format!("could not persist adblock state: {e}"))?;
        self.enabled = enabled;
        if enabled {
            self.start_resolver();
        } else {
            self.shutdown();
            self.last_error = None;
        }
        state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            actor,
            "set_adblock",
            if enabled { "enabled" } else { "disabled" },
        )
        .map_err(|e| format!("could not audit adblock state: {e}"))?;
        Ok(())
    }

    pub fn replace_list(
        &mut self,
        list_id: u32,
        name: String,
        license: String,
        url: Option<String>,
        content: String,
        actor: Actor,
    ) -> Result<(), String> {
        let parsed = parse_filter_list(&content, list_id, FilterRuleOrigin::Subscription);
        let info = AdblockListInfo {
            list_id,
            name,
            license,
            url,
            domain_rules: parsed.domain_rules.len() as u32,
            network_rules: parsed.network_rules.len() as u32,
            unsupported_lines: parsed.unsupported_lines,
            updated_unix_ms: state::now_unix_ms(),
        };
        let metadata = serde_json::to_string(&info).map_err(|e| e.to_string())?;
        state::replace_adblock_list(list_id, &metadata, &content)
            .map_err(|e| format!("could not persist adblock list: {e}"))?;
        self.reload_rules()
            .map_err(|e| format!("could not reload adblock rules: {e}"))?;
        state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            actor,
            "replace_adblock_list",
            &format!("list_id:{list_id}"),
        )
        .map_err(|e| format!("could not audit list replacement: {e}"))?;
        Ok(())
    }

    pub fn remove_list(&mut self, list_id: u32, actor: Actor) -> Result<(), String> {
        state::remove_adblock_list(list_id)
            .map_err(|e| format!("could not remove adblock list: {e}"))?;
        self.reload_rules()
            .map_err(|e| format!("could not reload adblock rules: {e}"))?;
        state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            actor,
            "remove_adblock_list",
            &format!("list_id:{list_id}"),
        )
        .map_err(|e| format!("could not audit list removal: {e}"))?;
        Ok(())
    }

    pub fn set_personal_list(
        &mut self,
        allow: bool,
        content: String,
        actor: Actor,
    ) -> Result<(), String> {
        let key = if allow {
            PERSONAL_ALLOW_KEY
        } else {
            PERSONAL_BLOCK_KEY
        };
        state::write_setting(key, &content)
            .map_err(|e| format!("could not persist personal list: {e}"))?;
        self.reload_rules()
            .map_err(|e| format!("could not reload adblock rules: {e}"))?;
        state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            actor,
            "set_personal_adblock_list",
            if allow { "allow" } else { "block" },
        )
        .map_err(|e| format!("could not audit personal list update: {e}"))?;
        Ok(())
    }

    pub fn test_domain(&self, input: String) -> DomainTestResult {
        let normalized = normalize_query_name(&input);
        let Some(name) = normalized.clone() else {
            return DomainTestResult {
                input,
                normalized_domain: None,
                decision: "invalid".into(),
                matched_pattern: None,
                list_id: None,
                line: None,
                origin: None,
            };
        };
        let index = self.runtime.index();
        let decision = index.decide_normalized(&name);
        let (decision_text, pattern, list_id, line, origin) = match decision {
            DomainDecision::Allow(m) => (
                "allowed",
                Some(m.pattern.to_string()),
                Some(m.list_id),
                Some(m.line),
                Some(format!("{:?}", m.origin)),
            ),
            DomainDecision::Block(m) => (
                "blocked",
                Some(m.pattern.to_string()),
                Some(m.list_id),
                Some(m.line),
                Some(format!("{:?}", m.origin)),
            ),
            DomainDecision::Forward => ("forwarded", None, None, None, None),
        };
        DomainTestResult {
            input,
            normalized_domain: normalized,
            decision: decision_text.into(),
            matched_pattern: pattern,
            list_id,
            line,
            origin,
        }
    }

    pub fn status(&self) -> AdblockStatus {
        let stats = self.runtime.stats();
        AdblockStatus {
            enabled: self.enabled,
            resolver_running: self.resolver.is_some(),
            listen_port: self.resolver_config.listen_port,
            bound_addresses: self
                .resolver
                .as_ref()
                .map(|r| r.bound_addresses.iter().map(ToString::to_string).collect())
                .unwrap_or_default(),
            upstreams: self
                .resolver_config
                .upstreams
                .iter()
                .map(ToString::to_string)
                .collect(),
            blocked_answer: format!("{:?}", self.resolver_config.blocked_answer),
            query_log_mode: format!("{:?}", self.resolver_config.query_log_mode),
            domain_rule_count: self.runtime.index().domain_rule_count,
            network_rule_count: self.network_rule_count,
            unsupported_lines: self.unsupported_lines,
            lists: self.lists.clone(),
            stats: AdblockStats {
                queries_total: stats.queries_total,
                blocked_total: stats.blocked_total,
                forwarded_total: stats.forwarded_total,
                upstream_errors_total: stats.upstream_errors_total,
                dropped_overload_total: stats.dropped_overload_total,
            },
            recent_queries: stats
                .recent_queries
                .iter()
                .map(|entry| AdblockQueryLogEntry {
                    time_unix_ms: entry.time_unix_ms,
                    name: entry.name.clone(),
                    query_type: entry.query_type.clone(),
                    result: entry.result.clone(),
                    matched_pattern: entry.matched_pattern.clone(),
                    list_id: entry.list_id,
                })
                .collect(),
            last_error: self.last_error.clone(),
        }
    }
}

fn safety_rules() -> Vec<DomainFilterRule> {
    let mut rules = Vec::new();
    for (line, name) in [
        "localhost",
        "localhost.localdomain",
        "local",
        "home.arpa",
        "invalid",
    ]
    .iter()
    .enumerate()
    {
        rules.push(DomainFilterRule {
            name: (*name).into(),
            kind: DomainPatternKind::DomainSuffix,
            action: FilterRuleAction::Allow,
            origin: FilterRuleOrigin::Safety,
            list_id: 0,
            line: line as u32 + 1,
        });
    }
    rules
}
