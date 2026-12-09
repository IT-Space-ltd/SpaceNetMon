use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum FilterRuleOrigin {
    /// Built-in protection for resolver upstreams, list hosts and local names.
    Safety,
    /// User-controlled personal allow/block entries.
    Personal,
    /// Entries received from a downloaded or imported subscription.
    Subscription,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum FilterRuleAction {
    Allow,
    Block,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum DomainPatternKind {
    /// A hosts-file exact-name entry. It does not match subdomains.
    ExactHost,
    /// A domain, wildcard or ||domain^ entry. It matches the name and subdomains.
    DomainSuffix,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DomainFilterRule {
    pub name: String,
    pub kind: DomainPatternKind,
    pub action: FilterRuleAction,
    pub origin: FilterRuleOrigin,
    pub list_id: u32,
    pub line: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkFilterRule {
    pub network: IpNet,
    pub action: FilterRuleAction,
    pub origin: FilterRuleOrigin,
    pub list_id: u32,
    pub line: u32,
}

#[derive(Clone, Debug, Default)]
pub struct ParsedFilterList {
    pub domain_rules: Vec<DomainFilterRule>,
    pub network_rules: Vec<NetworkFilterRule>,
    pub unsupported_lines: u32,
    pub comment_lines: u32,
}

fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let mut labels = lower.split('.');
    let valid = labels.all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    valid.then_some(lower)
}

fn parse_hosts_line(
    line: &str,
    list_id: u32,
    line_no: u32,
    origin: FilterRuleOrigin,
) -> Option<ParsedFilterList> {
    let mut parts = line.split_whitespace();
    let first = parts.next()?;
    if first.parse::<IpAddr>().is_err() {
        return None;
    }
    let mut parsed = ParsedFilterList::default();
    let mut count = 0u32;
    for host in parts {
        if host.starts_with('#') {
            break;
        }
        if let Some(name) = normalize_domain(host) {
            parsed.domain_rules.push(DomainFilterRule {
                name,
                kind: DomainPatternKind::ExactHost,
                action: FilterRuleAction::Block,
                origin,
                list_id,
                line: line_no,
            });
            count += 1;
        } else {
            parsed.unsupported_lines += 1;
        }
    }
    (count > 0).then_some(parsed)
}

fn parse_network(
    text: &str,
    action: FilterRuleAction,
    origin: FilterRuleOrigin,
    list_id: u32,
    line: u32,
) -> Option<NetworkFilterRule> {
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Some(NetworkFilterRule {
            network: IpNet::from(ip),
            action,
            origin,
            list_id,
            line,
        });
    }
    text.parse::<IpNet>().ok().map(|network| NetworkFilterRule {
        network,
        action,
        origin,
        list_id,
        line,
    })
}

fn adblock_domain_pattern(text: &str) -> Option<(&str, FilterRuleAction)> {
    let (action, rest) = if let Some(rest) = text.strip_prefix("@@||") {
        (FilterRuleAction::Allow, rest)
    } else if let Some(rest) = text.strip_prefix("||") {
        (FilterRuleAction::Block, rest)
    } else {
        return None;
    };
    let end = rest.find('^')?;
    let domain = &rest[..end];
    let after = &rest[end + 1..];
    // Domain-only rules may carry cosmetic/network modifiers after '$'. Path,
    // regex and element-hiding rules are deliberately not guessed.
    if !(after.is_empty() || after.starts_with('$')) || domain.contains('/') {
        return None;
    }
    Some((domain, action))
}

pub fn parse_filter_list(input: &str, list_id: u32, origin: FilterRuleOrigin) -> ParsedFilterList {
    let mut out = ParsedFilterList::default();
    for (index, original_line) in input.lines().enumerate() {
        let line_no = index as u32 + 1;
        let line = original_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') || line.starts_with('!') || line.starts_with('[') {
            out.comment_lines += 1;
            continue;
        }

        let mut action = FilterRuleAction::Block;
        let mut domain_text = line;
        let kind = DomainPatternKind::DomainSuffix;
        let mut parsed_rule = false;

        if let Some((domain, adblock_action)) = adblock_domain_pattern(line) {
            action = adblock_action;
            domain_text = domain;
            if let Some(name) = normalize_domain(domain_text) {
                out.domain_rules.push(DomainFilterRule {
                    name,
                    kind,
                    action,
                    origin,
                    list_id,
                    line: line_no,
                });
                parsed_rule = true;
            }
        } else if let Some(hosts) = parse_hosts_line(line, list_id, line_no, origin) {
            out.domain_rules.extend(hosts.domain_rules);
            out.unsupported_lines += hosts.unsupported_lines;
            continue;
        } else if let Some(network) = parse_network(line, action, origin, list_id, line_no) {
            out.network_rules.push(network);
            continue;
        } else {
            if let Some(stripped) = line.strip_prefix("*.") {
                domain_text = stripped;
            }
            if !domain_text.contains(char::is_whitespace)
                && !domain_text.contains('/')
                && !domain_text.contains('*')
            {
                if let Some(name) = normalize_domain(domain_text) {
                    out.domain_rules.push(DomainFilterRule {
                        name,
                        kind,
                        action,
                        origin,
                        list_id,
                        line: line_no,
                    });
                    parsed_rule = true;
                }
            }
        }
        if !parsed_rule {
            out.unsupported_lines += 1;
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RuleMeta {
    kind: DomainPatternKind,
    list_id: u32,
    line: u32,
}

#[derive(Default)]
struct RuleSpace {
    exact_hosts: HashMap<Box<str>, RuleMeta>,
    suffixes: HashMap<Box<str>, RuleMeta>,
}

impl RuleSpace {
    fn insert(&mut self, rule: &DomainFilterRule) {
        let meta = RuleMeta {
            kind: rule.kind,
            list_id: rule.list_id,
            line: rule.line,
        };
        match rule.kind {
            DomainPatternKind::ExactHost => {
                self.exact_hosts.insert(rule.name.as_str().into(), meta)
            }
            DomainPatternKind::DomainSuffix => {
                self.suffixes.insert(rule.name.as_str().into(), meta)
            }
        };
    }

    fn lookup<'a>(&'a self, normalized_name: &str) -> Option<(&'a str, RuleMeta)> {
        if let Some((key, meta)) = self.exact_hosts.get_key_value(normalized_name) {
            return Some((&**key, *meta));
        }
        let mut start = 0usize;
        loop {
            let candidate = &normalized_name[start..];
            if let Some((key, meta)) = self.suffixes.get_key_value(candidate) {
                return Some((&**key, *meta));
            }
            let dot = normalized_name[start..].find('.')? + start;
            start = dot + 1;
            if start >= normalized_name.len() {
                return None;
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainMatch<'a> {
    pub pattern: &'a str,
    pub kind: DomainPatternKind,
    pub action: FilterRuleAction,
    pub origin: FilterRuleOrigin,
    pub list_id: u32,
    pub line: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainDecision<'a> {
    Allow(DomainMatch<'a>),
    Block(DomainMatch<'a>),
    Forward,
}

impl DomainDecision<'_> {
    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Block(_))
    }
}

#[derive(Default)]
pub struct CompiledDomainIndex {
    safety_allow: RuleSpace,
    personal_allow: RuleSpace,
    personal_block: RuleSpace,
    subscription_exceptions: RuleSpace,
    subscription_blocks: RuleSpace,
    pub domain_rule_count: usize,
}

impl CompiledDomainIndex {
    pub fn compile(rules: &[DomainFilterRule]) -> Self {
        let mut index = Self {
            domain_rule_count: rules.len(),
            ..Self::default()
        };
        for rule in rules {
            let space = match (rule.origin, rule.action) {
                (FilterRuleOrigin::Safety, FilterRuleAction::Allow) => &mut index.safety_allow,
                (FilterRuleOrigin::Personal, FilterRuleAction::Allow) => &mut index.personal_allow,
                (FilterRuleOrigin::Personal, FilterRuleAction::Block) => &mut index.personal_block,
                (FilterRuleOrigin::Subscription, FilterRuleAction::Allow) => {
                    &mut index.subscription_exceptions
                }
                (FilterRuleOrigin::Subscription, FilterRuleAction::Block) => {
                    &mut index.subscription_blocks
                }
                // A malformed safety block must not be capable of blocking the
                // resolver itself; keep it in the lowest-precedence space.
                (FilterRuleOrigin::Safety, FilterRuleAction::Block) => {
                    &mut index.subscription_blocks
                }
            };
            space.insert(rule);
        }
        index
    }

    /// Decide a DNS name without allocating. Input must already be lower-case
    /// ASCII/punycode; callers use `normalize_query_name` for untrusted input.
    pub fn decide_normalized(&self, normalized_name: &str) -> DomainDecision<'_> {
        // This closure cannot be generic over self lifetime in older Rust
        // syntax, so perform the five precedence lookups explicitly.
        if let Some((pattern, meta)) = self.safety_allow.lookup(normalized_name) {
            return DomainDecision::Allow(DomainMatch {
                pattern,
                kind: meta.kind,
                action: FilterRuleAction::Allow,
                origin: FilterRuleOrigin::Safety,
                list_id: meta.list_id,
                line: meta.line,
            });
        }
        if let Some((pattern, meta)) = self.personal_allow.lookup(normalized_name) {
            return DomainDecision::Allow(DomainMatch {
                pattern,
                kind: meta.kind,
                action: FilterRuleAction::Allow,
                origin: FilterRuleOrigin::Personal,
                list_id: meta.list_id,
                line: meta.line,
            });
        }
        if let Some((pattern, meta)) = self.personal_block.lookup(normalized_name) {
            return DomainDecision::Block(DomainMatch {
                pattern,
                kind: meta.kind,
                action: FilterRuleAction::Block,
                origin: FilterRuleOrigin::Personal,
                list_id: meta.list_id,
                line: meta.line,
            });
        }
        if let Some((pattern, meta)) = self.subscription_exceptions.lookup(normalized_name) {
            return DomainDecision::Allow(DomainMatch {
                pattern,
                kind: meta.kind,
                action: FilterRuleAction::Allow,
                origin: FilterRuleOrigin::Subscription,
                list_id: meta.list_id,
                line: meta.line,
            });
        }
        if let Some((pattern, meta)) = self.subscription_blocks.lookup(normalized_name) {
            return DomainDecision::Block(DomainMatch {
                pattern,
                kind: meta.kind,
                action: FilterRuleAction::Block,
                origin: FilterRuleOrigin::Subscription,
                list_id: meta.list_id,
                line: meta.line,
            });
        }
        DomainDecision::Forward
    }

    pub fn decide(&self, untrusted_name: &str) -> Option<DomainDecision<'_>> {
        normalize_query_name(untrusted_name)
            .as_deref()
            .map(|name| self.decide_normalized(name))
    }
}

pub fn normalize_query_name(raw: &str) -> Option<String> {
    normalize_domain(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile(lines: &str) -> CompiledDomainIndex {
        let parsed = parse_filter_list(lines, 7, FilterRuleOrigin::Subscription);
        CompiledDomainIndex::compile(&parsed.domain_rules)
    }

    #[test]
    fn plain_and_adblock_domain_rules_match_subdomains() {
        let index = compile("example.com\n||tracking.test^\n*.wild.test\n");
        assert!(index.decide("example.com").unwrap().is_blocked());
        assert!(index.decide("www.example.com").unwrap().is_blocked());
        assert!(index.decide("a.tracking.test").unwrap().is_blocked());
        assert!(index.decide("x.y.wild.test").unwrap().is_blocked());
        assert!(!index.decide("notexample.com").unwrap().is_blocked());
    }

    #[test]
    fn hosts_file_entries_are_exact_only() {
        let parsed = parse_filter_list(
            "0.0.0.0 exact.test\n127.0.0.1 exact2.test\n",
            1,
            FilterRuleOrigin::Subscription,
        );
        assert_eq!(parsed.domain_rules.len(), 2);
        let index = CompiledDomainIndex::compile(&parsed.domain_rules);
        assert!(index.decide("exact.test").unwrap().is_blocked());
        assert!(!index.decide("www.exact.test").unwrap().is_blocked());
    }

    #[test]
    fn precedence_is_safety_personal_allow_personal_block_exception_then_lists() {
        let parsed = parse_filter_list(
            "bad.test\n@@||exception.test^\n",
            9,
            FilterRuleOrigin::Subscription,
        );
        let mut rules = parsed.domain_rules;
        rules.push(DomainFilterRule {
            name: "bad.test".into(),
            kind: DomainPatternKind::DomainSuffix,
            action: FilterRuleAction::Block,
            origin: FilterRuleOrigin::Personal,
            list_id: 1,
            line: 1,
        });
        rules.push(DomainFilterRule {
            name: "bad.test".into(),
            kind: DomainPatternKind::DomainSuffix,
            action: FilterRuleAction::Allow,
            origin: FilterRuleOrigin::Personal,
            list_id: 2,
            line: 1,
        });
        rules.push(DomainFilterRule {
            name: "bad.test".into(),
            kind: DomainPatternKind::DomainSuffix,
            action: FilterRuleAction::Allow,
            origin: FilterRuleOrigin::Safety,
            list_id: 0,
            line: 1,
        });
        let index = CompiledDomainIndex::compile(&rules);
        assert!(matches!(
            index.decide("bad.test").unwrap(),
            DomainDecision::Allow(DomainMatch {
                origin: FilterRuleOrigin::Safety,
                ..
            })
        ));
        assert!(matches!(
            index.decide("sub.exception.test").unwrap(),
            DomainDecision::Allow(_)
        ));
    }

    #[test]
    fn underscore_names_and_network_entries_are_accepted() {
        let parsed = parse_filter_list(
            "under_score.test\n192.0.2.10\n2001:db8::/32\n/regex/unsupported\n",
            1,
            FilterRuleOrigin::Subscription,
        );
        assert_eq!(parsed.domain_rules.len(), 1);
        assert_eq!(parsed.network_rules.len(), 2);
        assert_eq!(parsed.unsupported_lines, 1);
    }

    #[test]
    fn lookup_prefer_exact_host_before_suffix_in_same_space() {
        let rules = vec![
            DomainFilterRule {
                name: "test".into(),
                kind: DomainPatternKind::DomainSuffix,
                action: FilterRuleAction::Block,
                origin: FilterRuleOrigin::Subscription,
                list_id: 1,
                line: 1,
            },
            DomainFilterRule {
                name: "exact.test".into(),
                kind: DomainPatternKind::ExactHost,
                action: FilterRuleAction::Block,
                origin: FilterRuleOrigin::Subscription,
                list_id: 2,
                line: 2,
            },
        ];
        let index = CompiledDomainIndex::compile(&rules);
        let DomainDecision::Block(m) = index.decide("exact.test").unwrap() else {
            panic!("expected block");
        };
        assert_eq!(m.kind, DomainPatternKind::ExactHost);
        assert_eq!(m.list_id, 2);
    }
}
