use super::facts::FactValue;
use super::findings::Finding;
use super::playbooks::RenderedPlaybookCard;
use super::settings;
use super::store::{self, AssistantCacheEntry, CacheKey};
use crate::db::Db;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter, Write as _};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_MODEL_INPUT_BYTES: usize = 4096;
pub const MAX_ENTITY_HINT_BYTES: usize = MAX_MODEL_INPUT_BYTES;
pub const MAX_RESTORED_OUTPUT_BYTES: usize = 8192;
pub const REWRITE_QUALITY_WINDOW_SIZE: usize = 20;
/// Seven failures in twenty outcomes is the first integer strictly over 30%.
pub const REWRITE_QUALITY_DISABLE_FAILURES: usize = 7;
/// AI-80 permits proactive background rewriting only for the top three
/// findings. Cache hits remain cheap; expansion-triggered rewriting is a later
/// AI16 performance integration rather than a hidden UI-thread blocking call.
pub const MAX_PROACTIVE_REWRITES_PER_REVIEW: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaskedText {
    text: String,
    replacements: BTreeMap<String, String>,
    input_truncated: bool,
}

impl MaskedText {
    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn replacements(&self) -> &BTreeMap<String, String> {
        &self.replacements
    }

    pub fn placeholder_count(&self) -> usize {
        self.replacements.len()
    }

    /// True when the hard byte cap clipped meaningful input. Such input is
    /// still useful to focused masker tests, but production inference must skip
    /// it because a clipped entity could otherwise leak in partially masked form.
    pub fn input_truncated(&self) -> bool {
        self.input_truncated
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidatorFailure {
    PlaceholderCountMismatch,
    UnknownPlaceholder,
    NovelEntity,
    NegationCountMismatch,
    LengthOutOfRange,
    RepeatedSentence,
    UnsupportedCharacters,
    ConversationArtifact,
    CopyRatioTooLow,
    UnsafePlainText,
    RestoredOutputTooLong,
}

impl Display for ValidatorFailure {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Self::PlaceholderCountMismatch => "placeholder counts differ",
            Self::UnknownPlaceholder => "unknown or malformed placeholder",
            Self::NovelEntity => "new digit, domain, IP, or date-like entity",
            Self::NegationCountMismatch => "negation count differs",
            Self::LengthOutOfRange => "output length ratio is outside the allowed range",
            Self::RepeatedSentence => "output repeats a sentence",
            Self::UnsupportedCharacters => "output contains unsupported characters",
            Self::ConversationArtifact => "output contains conversational or question artifacts",
            Self::CopyRatioTooLow => "output copies too little of the input",
            Self::UnsafePlainText => "output is not plain inert text",
            Self::RestoredOutputTooLong => "restored output exceeds the length cap",
        };
        formatter.write_str(text)
    }
}

impl Error for ValidatorFailure {}

fn push_capped(output: &mut String, character: char, cap_bytes: usize) -> bool {
    if output.len() + character.len_utf8() > cap_bytes {
        return false;
    }
    output.push(character);
    true
}

/// Normalize model input into one plain line. Control characters and the
/// prompt-forbidden markup/JSON-shaped characters become spaces, whitespace is
/// collapsed, and the byte cap never splits a UTF-8 character.
pub fn sanitize_model_input(input: &str) -> String {
    sanitize_limited(input, MAX_MODEL_INPUT_BYTES)
}

fn sanitize_limited(input: &str, cap_bytes: usize) -> String {
    let mut output = String::with_capacity(input.len().min(cap_bytes));
    let mut pending_space = false;
    for character in input.trim().chars() {
        let plain = if character.is_control()
            || character.is_whitespace()
            || matches!(character, '{' | '}' | '<' | '>' | '[' | ']' | '`')
        {
            None
        } else {
            Some(character)
        };
        if let Some(character) = plain {
            if pending_space && !output.is_empty() && !push_capped(&mut output, ' ', cap_bytes) {
                break;
            }
            pending_space = false;
            if !push_capped(&mut output, character, cap_bytes) {
                break;
            }
        } else {
            pending_space = true;
        }
    }
    output
}

fn sanitize_entity_hint(hint: &str) -> Option<String> {
    let hint = sanitize_limited(hint, MAX_ENTITY_HINT_BYTES);
    (!hint.is_empty()).then_some(hint)
}

fn is_boundary_character(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
}

fn has_text_boundaries(text: &str, start: usize, end: usize) -> bool {
    let before = text[..start].chars().next_back();
    let after = text[end..].chars().next();
    before.is_none_or(|character| !is_boundary_character(character))
        && after.is_none_or(|character| !is_boundary_character(character))
}

fn entity_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(byte, b'.' | b'_' | b':' | b'-' | b'@' | b'*' | b'/' | b'%')
}

fn is_placeholder_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() >= 2 && bytes[0] == b'X' && bytes[1..].iter().all(u8::is_ascii_digit)
}

fn is_domain_like(token: &str) -> bool {
    let trimmed = token.trim_matches(|character| matches!(character, '.' | ':'));
    if !trimmed.contains('.') || !trimmed.bytes().any(|byte| byte.is_ascii_alphabetic()) {
        return false;
    }
    let labels = trimmed
        .split('.')
        .filter(|label| !label.is_empty())
        .collect::<Vec<_>>();
    if labels.len() < 2 {
        return false;
    }
    let valid_labels = labels.iter().all(|label| {
        label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'*'))
    });
    let final_label = labels.last().copied().unwrap_or_default();
    valid_labels
        && final_label.len() >= 2
        && final_label.bytes().all(|byte| byte.is_ascii_alphabetic())
}

fn is_entity_token(token: &str) -> bool {
    is_placeholder_token(token)
        || token.bytes().any(|byte| byte.is_ascii_digit())
        || is_domain_like(token)
        || token.contains("://")
        || token.to_ascii_lowercase().starts_with("www.")
}

fn collect_hint_spans(text: &str, hints: &[String]) -> (Vec<(usize, usize)>, Vec<bool>) {
    let mut occupied = vec![false; text.len()];
    let mut spans = Vec::new();
    let mut prepared = hints
        .iter()
        .filter_map(|hint| sanitize_entity_hint(hint))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    prepared.sort_by(|left, right| right.len().cmp(&left.len()).then_with(|| left.cmp(right)));
    for hint in prepared {
        if hint.len() > text.len() {
            continue;
        }
        for (start, matched) in text.match_indices(&hint) {
            let end = start + matched.len();
            if !has_text_boundaries(text, start, end)
                || occupied[start..end].iter().any(|occupied| *occupied)
            {
                continue;
            }
            for byte_occupied in &mut occupied[start..end] {
                *byte_occupied = true;
            }
            spans.push((start, end));
        }
    }
    (spans, occupied)
}

fn collect_lexical_spans(text: &str, occupied: &[bool]) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if occupied.get(index).copied().unwrap_or(false) || !entity_token_byte(bytes[index]) {
            index += 1;
            continue;
        }
        let start = index;
        while index < bytes.len()
            && !occupied.get(index).copied().unwrap_or(false)
            && entity_token_byte(bytes[index])
        {
            index += 1;
        }
        let end = index;
        if end <= start {
            continue;
        }
        let token = &text[start..end];
        let core_len = token
            .trim_end_matches(|character| matches!(character, '.' | ':' | '-' | '/'))
            .len();
        let core = &token[..core_len];
        if !core.is_empty() && is_entity_token(core) {
            spans.push((start, start + core_len));
        }
    }
    spans
}

/// Mask exact fact/subject entity hints first, then domain/IP/date/number-like
/// lexical tokens. Repeated exact entities reuse the same placeholder; literal
/// placeholder-shaped source tokens are themselves treated as entities so
/// restoration cannot corrupt pre-existing text.
pub fn mask_model_input(input: &str, entity_hints: &[String]) -> MaskedText {
    let sanitized = sanitize_model_input(input);
    let probe = sanitize_limited(input, usize::MAX);
    let input_truncated = probe.len() > sanitized.len();
    let (mut spans, occupied) = collect_hint_spans(&sanitized, entity_hints);
    spans.extend(collect_lexical_spans(&sanitized, &occupied));
    spans.sort_unstable_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    spans.dedup();

    let mut output = String::with_capacity(sanitized.len());
    let mut replacements = BTreeMap::new();
    let mut entity_placeholders: BTreeMap<String, String> = BTreeMap::new();
    let mut cursor = 0;
    let mut next_placeholder = 1_usize;
    for (start, end) in spans {
        if start < cursor || end > sanitized.len() {
            continue;
        }
        output.push_str(&sanitized[cursor..start]);
        let entity = sanitized[start..end].to_string();
        let placeholder = entity_placeholders
            .entry(entity.clone())
            .or_insert_with(|| {
                let placeholder = format!("X{next_placeholder}");
                next_placeholder += 1;
                placeholder
            })
            .clone();
        replacements.insert(placeholder.clone(), entity);
        output.push_str(&placeholder);
        cursor = end;
    }
    output.push_str(&sanitized[cursor..]);
    MaskedText {
        text: output,
        replacements,
        input_truncated,
    }
}

fn placeholder_token_end(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes.get(start).copied() != Some(b'X') {
        return None;
    }
    let mut end = start + 1;
    while bytes.get(end).is_some_and(u8::is_ascii_digit) {
        end += 1;
    }
    if end == start + 1 {
        return None;
    }
    let before_ok =
        start == 0 || !is_boundary_character(text[..start].chars().next_back().unwrap_or(' '));
    let after_ok =
        end == text.len() || !is_boundary_character(text[end..].chars().next().unwrap_or(' '));
    (before_ok && after_ok).then_some(end)
}

fn placeholder_counts(text: &str) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    let bytes = text.as_bytes();
    for start in 0..bytes.len() {
        if let Some(end) = placeholder_token_end(text, start) {
            *counts.entry(text[start..end].to_string()).or_insert(0) += 1;
        }
    }
    counts
}

fn malformed_placeholder_exists(text: &str) -> bool {
    let mut current = String::new();
    let check = |token: &str| {
        let bytes = token.as_bytes();
        if bytes.len() >= 2 && bytes[0] == b'X' && bytes[1].is_ascii_digit() {
            let digits = bytes
                .iter()
                .skip(1)
                .take_while(|byte| byte.is_ascii_digit())
                .count();
            return !is_placeholder_token(token) || digits + 1 != token.len();
        }
        false
    };
    for character in text.chars() {
        if character.is_ascii_alphanumeric() {
            current.push(character);
        } else {
            if check(&current) {
                return true;
            }
            current.clear();
        }
    }
    check(&current)
}

fn entity_signatures(text: &str, valid_placeholders: &BTreeSet<&str>) -> BTreeSet<String> {
    let bytes = text.as_bytes();
    let mut signatures = BTreeSet::new();
    let mut index = 0;
    while index < bytes.len() {
        if !entity_token_byte(bytes[index]) {
            index += 1;
            continue;
        }
        let start = index;
        while index < bytes.len() && entity_token_byte(bytes[index]) {
            index += 1;
        }
        let token = &text[start..index];
        let core_len = token
            .trim_end_matches(|character| matches!(character, '.' | ':' | '-' | '/'))
            .len();
        let token = &token[..core_len];
        if token.is_empty() || valid_placeholders.contains(token) {
            continue;
        }
        if is_entity_token(token) {
            signatures.insert(token.to_ascii_lowercase());
        }
    }
    signatures
}

fn words(text: &str) -> Vec<String> {
    text.split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

fn negation_count(text: &str) -> usize {
    text.to_ascii_lowercase()
        .split(|character: char| !(character.is_ascii_alphabetic() || character == '\''))
        .filter(|token| {
            matches!(*token, "not" | "no" | "never" | "cannot" | "without")
                || token.ends_with("n't")
        })
        .count()
}

fn repeated_sentence_exists(text: &str) -> bool {
    let mut seen = BTreeSet::new();
    for sentence in text.split(['.', '!', '?']) {
        let normalized = words(sentence).join(" ");
        if !normalized.is_empty() && !seen.insert(normalized) {
            return true;
        }
    }
    false
}

fn copy_ratio_at_least(
    input_words: &[String],
    output_words: &[String],
    numerator: usize,
    denominator: usize,
) -> bool {
    if output_words.is_empty() {
        return false;
    }
    let mut remaining: BTreeMap<&str, usize> = BTreeMap::new();
    for word in input_words {
        *remaining.entry(word.as_str()).or_insert(0) += 1;
    }
    let mut copied = 0_usize;
    for word in output_words {
        if let Some(count) = remaining.get_mut(word.as_str())
            && *count > 0
        {
            *count -= 1;
            copied += 1;
        }
    }
    copied.saturating_mul(denominator) >= output_words.len().saturating_mul(numerator)
}

fn contains_conversation_artifact(output: &str) -> bool {
    let lowercase = output.to_ascii_lowercase();
    output.contains('?')
        || lowercase.contains("you can ask")
        || lowercase.contains("as an ai")
        || words(output).iter().any(|word| word == "i")
}

fn contains_unsafe_non_plain_text(output: &str) -> bool {
    let lowercase = output.to_ascii_lowercase();
    output
        .chars()
        .any(|character| matches!(character, '{' | '}' | '<' | '>' | '[' | ']' | '`'))
        || lowercase.contains("http://")
        || lowercase.contains("https://")
        || lowercase.contains("www.")
}

/// Validate generated masked output before placeholders are restored. The
/// checks intentionally compare only shape, counts, and tokens, never semantic
/// meaning; AI14 owns the manual meaning evaluation.
pub fn validate_masked_output(
    masked_input: &MaskedText,
    output: &str,
) -> Result<(), ValidatorFailure> {
    let output = output.trim();
    if output
        .chars()
        .any(|character| !(0x20..=0x7e).contains(&(character as u32)))
    {
        return Err(ValidatorFailure::UnsupportedCharacters);
    }
    if contains_unsafe_non_plain_text(output) {
        return Err(ValidatorFailure::UnsafePlainText);
    }
    if malformed_placeholder_exists(output) {
        return Err(ValidatorFailure::UnknownPlaceholder);
    }
    let input_counts = placeholder_counts(masked_input.text());
    let output_counts = placeholder_counts(output);
    if output_counts
        .keys()
        .any(|placeholder| !input_counts.contains_key(placeholder))
    {
        return Err(ValidatorFailure::UnknownPlaceholder);
    }
    if input_counts != output_counts {
        return Err(ValidatorFailure::PlaceholderCountMismatch);
    }
    let valid_placeholders = input_counts
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let input_entities = entity_signatures(masked_input.text(), &valid_placeholders);
    let output_entities = entity_signatures(output, &valid_placeholders);
    if output_entities
        .iter()
        .any(|entity| !input_entities.contains(entity))
    {
        return Err(ValidatorFailure::NovelEntity);
    }
    if negation_count(masked_input.text()) != negation_count(output) {
        return Err(ValidatorFailure::NegationCountMismatch);
    }
    let input_words = words(masked_input.text());
    let output_words = words(output);
    if output_words.is_empty()
        || output_words.len().saturating_mul(2) < input_words.len()
        || output_words.len().saturating_mul(2) > input_words.len().saturating_mul(3)
    {
        return Err(ValidatorFailure::LengthOutOfRange);
    }
    if repeated_sentence_exists(output) {
        return Err(ValidatorFailure::RepeatedSentence);
    }
    if contains_conversation_artifact(output) {
        return Err(ValidatorFailure::ConversationArtifact);
    }
    if !copy_ratio_at_least(&input_words, &output_words, 2, 5) {
        return Err(ValidatorFailure::CopyRatioTooLow);
    }
    Ok(())
}

/// Restore placeholders after validation. Unknown placeholders are treated as
/// validation failures even though normal control flow validates first.
pub fn restore_masked_output(
    masked_input: &MaskedText,
    output: &str,
) -> Result<String, ValidatorFailure> {
    let output = output.trim();
    let mut restored = String::with_capacity(output.len());
    let bytes = output.as_bytes();
    let mut cursor = 0;
    for start in 0..bytes.len() {
        let Some(end) = placeholder_token_end(output, start) else {
            continue;
        };
        if start < cursor {
            continue;
        }
        restored.push_str(&output[cursor..start]);
        let placeholder = &output[start..end];
        let Some(entity) = masked_input.replacements.get(placeholder) else {
            return Err(ValidatorFailure::UnknownPlaceholder);
        };
        restored.push_str(entity);
        cursor = end;
    }
    restored.push_str(&output[cursor..]);
    if restored.len() > MAX_RESTORED_OUTPUT_BYTES {
        return Err(ValidatorFailure::RestoredOutputTooLong);
    }
    Ok(restored)
}

/// AI-45 cache key: SHA-256 over the masked input, prompt version, and model
/// version. Length prefixes make the tuple encoding unambiguous; only the
/// digest is persisted as the cache key.
pub fn rewrite_cache_key(
    masked_input: &str,
    prompt_version: &str,
    model_version: &str,
) -> CacheKey {
    let mut hasher = Sha256::new();
    for part in [masked_input, prompt_version, model_version] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    let digest = hasher.finalize();
    let mut encoded = String::with_capacity(64);
    for byte in digest.iter().copied() {
        let _ = write!(encoded, "{byte:02x}");
    }
    CacheKey::new(encoded).expect("a lowercase SHA-256 hex digest is a valid cache key")
}

pub fn entity_hints_for_finding(finding: &Finding) -> Vec<String> {
    let mut hints = vec![finding.subject.id.clone()];
    for fact_value in finding.facts.values() {
        match fact_value {
            FactValue::Text(value) => hints.push(value.clone()),
            FactValue::Integer(value) => hints.push(value.to_string()),
            FactValue::Boolean(_) => {}
            FactValue::TimestampUnixMs(value) => hints.push(value.to_string()),
            FactValue::DurationMs(value) => hints.push(value.to_string()),
            FactValue::TextList(values) => {
                hints.push(values.join(", "));
                hints.extend(values.iter().cloned());
            }
            FactValue::IntegerList(values) => {
                hints.extend(values.iter().map(ToString::to_string));
            }
        }
    }
    hints.sort();
    hints.dedup();
    hints
}

fn quality_window(db: &Db) -> Vec<bool> {
    db.get_setting(settings::REWRITE_QUALITY_WINDOW_SETTING, "")
        .chars()
        .filter_map(|character| match character {
            '1' => Some(true),
            '0' => Some(false),
            _ => None,
        })
        .collect()
}

pub fn quality_window_counts(db: &Db) -> (usize, usize) {
    let window = quality_window(db);
    let failures = window.iter().filter(|success| !**success).count();
    (failures, window.len())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RewriteQualityStatus {
    pub validation_failures: usize,
    pub window_len: usize,
    pub quality_disabled: bool,
}

/// Record one validator outcome as a Boolean only. No input, output, entity,
/// or validator-detail text is stored in the quality window.
pub fn record_validation_outcome(db: &Db, success: bool) -> RewriteQualityStatus {
    let mut window = quality_window(db);
    window.push(success);
    if window.len() > REWRITE_QUALITY_WINDOW_SIZE {
        let excess = window.len() - REWRITE_QUALITY_WINDOW_SIZE;
        window.drain(..excess);
    }
    let encoded = window
        .iter()
        .map(|success| if *success { '1' } else { '0' })
        .collect::<String>();
    db.set_setting(settings::REWRITE_QUALITY_WINDOW_SETTING, &encoded);
    let validation_failures = window.iter().filter(|success| !**success).count();
    let quality_disabled = window.len() == REWRITE_QUALITY_WINDOW_SIZE
        && validation_failures >= REWRITE_QUALITY_DISABLE_FAILURES;
    if quality_disabled {
        settings::set_model_enabled(db, false);
        db.set_setting(
            settings::MODEL_QUALITY_NOTE_SETTING,
            settings::MODEL_QUALITY_DISABLED_MESSAGE,
        );
        super::model_helper::shutdown();
        db.log_event(
            "assistant",
            &format!(
                "Assistant model disabled after {validation_failures} validation failures in a rolling window of {REWRITE_QUALITY_WINDOW_SIZE} rewrite outcomes"
            ),
        );
    }
    RewriteQualityStatus {
        validation_failures,
        window_len: window.len(),
        quality_disabled,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlainWordsRewrite {
    pub text: String,
    pub ai_generated: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RewriteBatchStats {
    pub cache_hits: usize,
    pub helper_attempts: usize,
    pub helper_failures: usize,
    pub input_rejections: usize,
    pub validation_successes: usize,
    pub validation_failures: usize,
    pub cache_writes: usize,
    pub cache_write_errors: usize,
    pub skipped: usize,
    pub quality_disabled: bool,
}

pub type RewriteInvoker<'a> =
    Box<dyn FnMut(&Db, &str, &str) -> Result<String, super::model_helper::HelperRewriteError> + 'a>;

/// Batch rewrite coordinator owned by the background review worker. It never
/// runs on the UI thread and stores only validated successful output.
pub struct RewriteBatch<'a> {
    db: &'a Db,
    invoker: RewriteInvoker<'a>,
    prompt_version: Option<String>,
    model_version: Option<String>,
    package_ready: Option<bool>,
    helper_unavailable_this_batch: bool,
    stats: RewriteBatchStats,
}

impl<'a> RewriteBatch<'a> {
    pub fn new(db: &'a Db, invoker: RewriteInvoker<'a>) -> Self {
        let versions = super::model_package::embedded_contract()
            .ok()
            .map(|contract| {
                (
                    contract.prompt_version.clone(),
                    format!(
                        "{}:{}:{}",
                        contract.package_version,
                        contract.model.revision,
                        contract.quantization.quantization_type
                    ),
                )
            });
        let (prompt_version, model_version) = versions
            .map(|(prompt, model)| (Some(prompt), Some(model)))
            .unwrap_or_default();
        Self {
            db,
            invoker,
            prompt_version,
            model_version,
            // Dependency-injected batches are used by focused tests without a
            // real model package. Production construction replaces this with
            // a lazy filesystem/hash inspection below.
            package_ready: Some(true),
            helper_unavailable_this_batch: false,
            stats: RewriteBatchStats::default(),
        }
    }

    fn package_ready(&mut self) -> bool {
        if let Some(ready) = self.package_ready {
            return ready;
        }
        let ready = super::model_package::embedded_contract()
            .map(|contract| {
                matches!(
                    super::model_package::inspect_local_package(
                        &super::model_package::default_models_root(),
                        contract,
                    ),
                    super::model_package::ModelPackageState::Installed { .. }
                )
            })
            .unwrap_or(false);
        self.package_ready = Some(ready);
        ready
    }

    pub fn rewrite_plain_words(
        &mut self,
        finding: &Finding,
        card: &RenderedPlaybookCard,
    ) -> PlainWordsRewrite {
        let fallback = || PlainWordsRewrite {
            text: card.meaning.clone(),
            ai_generated: false,
        };
        if !settings::model_enabled(self.db) {
            self.stats.skipped += 1;
            return fallback();
        }
        let (Some(prompt_version), Some(model_version)) =
            (self.prompt_version.clone(), self.model_version.clone())
        else {
            self.stats.skipped += 1;
            return fallback();
        };
        let source = format!("{} {}", card.meaning.trim(), card.why.trim());
        let hints = entity_hints_for_finding(finding);
        let masked = mask_model_input(&source, &hints);
        if masked.text().is_empty()
            || masked.text().len() > MAX_MODEL_INPUT_BYTES
            || masked.input_truncated()
        {
            self.stats.skipped += 1;
            return fallback();
        }
        let cache_key = rewrite_cache_key(masked.text(), &prompt_version, &model_version);
        let cache_entry = store::cache_entry(self.db, &cache_key)
            .ok()
            .flatten()
            .filter(|entry| !entry.text.trim().is_empty());
        if let Some(entry) = cache_entry {
            let cached = validate_masked_output(&masked, entry.text.trim())
                .and_then(|()| restore_masked_output(&masked, entry.text.trim()));
            if let Ok(restored) = cached {
                self.stats.cache_hits += 1;
                return PlainWordsRewrite {
                    text: restored,
                    ai_generated: true,
                };
            }
            // A cache row is local data, not trusted input. Invalid rows are
            // treated as misses and overwritten only by a freshly validated
            // masked result; they do not count as model-quality failures.
        }

        if self.helper_unavailable_this_batch
            || self.stats.helper_attempts >= MAX_PROACTIVE_REWRITES_PER_REVIEW
            || !self.package_ready()
        {
            self.stats.skipped += 1;
            return fallback();
        }
        self.stats.helper_attempts += 1;
        let generated = match (self.invoker)(self.db, masked.text(), &prompt_version) {
            Ok(text) => text,
            Err(error) if error.input_rejected() => {
                self.stats.input_rejections += 1;
                return fallback();
            }
            Err(_) => {
                self.stats.helper_failures += 1;
                self.helper_unavailable_this_batch = true;
                return fallback();
            }
        };
        let generated_masked = generated.trim().to_string();
        let validated = validate_masked_output(&masked, &generated_masked)
            .and_then(|()| restore_masked_output(&masked, &generated_masked));
        match validated {
            Ok(restored) => {
                self.stats.validation_successes += 1;
                record_validation_outcome(self.db, true);
                let created = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
                    .min(i64::MAX as u64) as i64;
                // Cache the validated masked model output rather than restored
                // text. The AI-45 key deliberately contains only the masked
                // input, so storing restored entities would reuse the wrong
                // name/address for a different finding with the same shape.
                let entry = AssistantCacheEntry {
                    key: cache_key,
                    text: generated_masked,
                    created,
                };
                match store::put_cache_entry(self.db, &entry) {
                    Ok(()) => self.stats.cache_writes += 1,
                    Err(_) => self.stats.cache_write_errors += 1,
                }
                PlainWordsRewrite {
                    text: restored,
                    ai_generated: true,
                }
            }
            Err(_) => {
                self.stats.validation_failures += 1;
                let status = record_validation_outcome(self.db, false);
                self.stats.quality_disabled |= status.quality_disabled;
                fallback()
            }
        }
    }

    pub fn finish(self, errors: &mut Vec<String>) -> RewriteBatchStats {
        if self.stats.validation_failures > 0 {
            let (window_failures, window_len) = quality_window_counts(self.db);
            self.db.log_event(
                "assistant",
                &format!(
                    "Assistant model validation failures in this review: {}; rolling window: {} failures in {} outcomes",
                    self.stats.validation_failures, window_failures, window_len
                ),
            );
        }
        if self.stats.input_rejections > 0 {
            self.db.log_event(
                "assistant",
                &format!(
                    "Assistant model skipped {} rewrite input(s) in this review",
                    self.stats.input_rejections
                ),
            );
        }
        if self.stats.helper_failures > 0 {
            self.db.log_event(
                "assistant",
                &format!(
                    "Assistant model helper rewrite failures in this review: {}",
                    self.stats.helper_failures
                ),
            );
        }
        if self.stats.cache_write_errors > 0 {
            errors.push(format!(
                "could not store {} assistant rewrite cache entrie(s)",
                self.stats.cache_write_errors
            ));
        }
        if self.stats.cache_writes > 0 {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
                .min(i64::MAX as u64) as i64;
            if let Err(error) = store::maintain_local_data(self.db, now) {
                errors.push(format!(
                    "could not prune assistant rewrite cache after writing: {error}"
                ));
            }
        }
        let mut stats = self.stats;
        stats.quality_disabled |= settings::model_quality_disabled_note(self.db).is_some();
        stats
    }
}

pub fn production_rewrite_batch(db: &Db) -> RewriteBatch<'_> {
    let mut batch = RewriteBatch::new(
        db,
        Box::new(|db, masked_text, prompt_version| {
            super::model_helper::rewrite_masked(db, masked_text, prompt_version)
        }),
    );
    // AI-51 permits the helper to start only when the model is enabled and a
    // verified package is downloaded. Inspect lazily on the background worker
    // after cache lookup so missing packages fall back without spawning the
    // helper or counting as model/helper failures.
    batch.package_ready = None;
    batch
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assistant::facts::{FactKey, FactMap, UnixMillis};
    use crate::assistant::findings::{FindingKind, Severity, Subject, SubjectKind};
    use crate::assistant::playbooks::{PlaybookGroup, PlaybookReference};

    fn input_with_entities() -> String {
        "Firefox uses example.com at 192.0.2.10:443 on 2026-12-20 because rule Allow Web has 31 days without hits.".to_string()
    }

    #[test]
    fn masking_round_trip_masks_entities_domains_ips_numbers_dates_and_names() {
        let masked = mask_model_input(
            &input_with_entities(),
            &[
                "Firefox".to_string(),
                "Allow Web".to_string(),
                "example.com".to_string(),
            ],
        );
        assert!(!masked.text().contains("Firefox"));
        assert!(!masked.text().contains("Allow Web"));
        assert!(!masked.text().contains("example.com"));
        assert!(!masked.text().contains("192.0.2.10"));
        assert!(!masked.text().contains("443"));
        assert!(!masked.text().contains("2026-12-20"));
        assert!(masked.text().contains("X1"));
        assert!(masked.placeholder_count() >= 6);
        let restored = restore_masked_output(&masked, masked.text()).expect("masked text restores");
        assert_eq!(restored, sanitize_model_input(&input_with_entities()));
    }

    #[test]
    fn repeated_entities_reuse_one_placeholder_and_literal_x_tokens_do_not_collide() {
        let masked = mask_model_input("X1 example.com example.com", &["example.com".to_string()]);
        let counts = placeholder_counts(masked.text());
        assert_eq!(counts.values().copied().collect::<Vec<_>>(), vec![1, 2]);
        assert_eq!(
            restore_masked_output(&masked, masked.text()).expect("restores"),
            "X1 example.com example.com"
        );
    }

    #[test]
    fn sentence_punctuation_stays_outside_lexical_entity_placeholders() {
        let masked = mask_model_input("example.com uses port 443.", &[]);
        assert!(masked.text().ends_with('.'), "{}", masked.text());
        assert!(masked.text().contains("X2."));
        assert_eq!(
            restore_masked_output(&masked, masked.text()).expect("restores"),
            "example.com uses port 443."
        );
    }

    #[test]
    fn sanitization_removes_controls_markup_shapes_and_caps_lengths() {
        let sanitized = sanitize_model_input("one\n two\t<tag> {json} `code` [array]");
        assert_eq!(sanitized, "one two tag json code array");
        let long = "x".repeat(MAX_MODEL_INPUT_BYTES + 100);
        assert_eq!(sanitize_model_input(&long).len(), MAX_MODEL_INPUT_BYTES);
        let unicode = "é".repeat(MAX_MODEL_INPUT_BYTES);
        assert!(sanitize_model_input(&unicode).len() <= MAX_MODEL_INPUT_BYTES);
    }

    #[test]
    fn masking_marks_capped_input_so_production_can_skip_partial_entities() {
        let exact_cap = "x".repeat(MAX_MODEL_INPUT_BYTES);
        assert!(!mask_model_input(&exact_cap, &[]).input_truncated());
        let beyond_cap = format!("{} secret-rule-name", exact_cap);
        assert!(mask_model_input(&beyond_cap, &["secret-rule-name".to_string()]).input_truncated());
    }

    fn simple_masked_input() -> MaskedText {
        mask_model_input(
            "This rule is broad and it never expires for example.com on port 443.",
            &["example.com".to_string()],
        )
    }

    fn copy_preserving_output(masked: &MaskedText) -> String {
        let mut output = masked.text().to_string();
        output = output.replacen("broad", "very broad", 1);
        output
    }

    #[test]
    fn validator_accepts_shape_preserving_output() {
        let masked = simple_masked_input();
        let output = copy_preserving_output(&masked);
        validate_masked_output(&masked, &output).expect("valid output passes");
        assert!(restore_masked_output(&masked, &output).is_ok());
    }

    #[test]
    fn validator_rejects_missing_and_unknown_placeholders() {
        let masked = simple_masked_input();
        let missing = copy_preserving_output(&masked).replacen("X1", "", 1);
        assert_eq!(
            validate_masked_output(&masked, &missing),
            Err(ValidatorFailure::PlaceholderCountMismatch)
        );
        let unknown = format!("{} X99", copy_preserving_output(&masked));
        assert_eq!(
            validate_masked_output(&masked, &unknown),
            Err(ValidatorFailure::UnknownPlaceholder)
        );
        let malformed = format!("{} X1abc", copy_preserving_output(&masked));
        assert_eq!(
            validate_masked_output(&masked, &malformed),
            Err(ValidatorFailure::UnknownPlaceholder)
        );
    }

    #[test]
    fn validator_rejects_new_digits_domains_ips_and_dates() {
        let masked = simple_masked_input();
        for addition in ["42", "bad.example", "198.51.100.4", "2027-01-01"] {
            let output = format!("{} {addition}", copy_preserving_output(&masked));
            assert_eq!(
                validate_masked_output(&masked, &output),
                Err(ValidatorFailure::NovelEntity),
                "{addition} must be rejected"
            );
        }
    }

    #[test]
    fn validator_rejects_negation_count_changes() {
        let masked = simple_masked_input();
        let output = copy_preserving_output(&masked).replacen("never", "always", 1);
        assert_eq!(
            validate_masked_output(&masked, &output),
            Err(ValidatorFailure::NegationCountMismatch)
        );
    }

    #[test]
    fn validator_rejects_length_outside_half_to_one_and_a_half_words() {
        let masked = simple_masked_input();
        assert_eq!(
            validate_masked_output(&masked, "never X1 X2"),
            Err(ValidatorFailure::LengthOutOfRange)
        );
        let long = format!(
            "{} very broad very broad very broad very broad very broad very broad",
            copy_preserving_output(&masked)
        );
        assert_eq!(
            validate_masked_output(&masked, &long),
            Err(ValidatorFailure::LengthOutOfRange)
        );
    }

    #[test]
    fn validator_rejects_repeated_sentences() {
        let masked = simple_masked_input();
        let output = copy_preserving_output(&masked);
        let repeated = format!("{output} Copy fails. Copy fails.");
        assert_eq!(
            validate_masked_output(&masked, &repeated),
            Err(ValidatorFailure::RepeatedSentence)
        );
    }

    #[test]
    fn validator_rejects_non_ascii_or_control_output() {
        let masked = simple_masked_input();
        for output in [
            format!("{}é", copy_preserving_output(&masked)),
            copy_preserving_output(&masked).replacen("broad", "broad\n", 1),
        ] {
            assert_eq!(
                validate_masked_output(&masked, &output),
                Err(ValidatorFailure::UnsupportedCharacters)
            );
        }
    }

    #[test]
    fn validator_rejects_chat_first_person_and_question_artifacts() {
        let masked = simple_masked_input();
        for addition in [
            "I think this",
            "you can ask more",
            "as an AI helper",
            "why?",
        ] {
            let output = format!("{} {addition}", copy_preserving_output(&masked));
            assert_eq!(
                validate_masked_output(&masked, &output),
                Err(ValidatorFailure::ConversationArtifact),
                "{addition} must be rejected"
            );
        }
    }

    #[test]
    fn validator_rejects_low_copy_ratio() {
        let masked = simple_masked_input();
        assert_eq!(
            validate_masked_output(&masked, "alpha beta gamma delta epsilon zeta never X1 X2"),
            Err(ValidatorFailure::CopyRatioTooLow)
        );
    }

    #[test]
    fn validator_rejects_markup_links_and_slint_shapes() {
        let masked = simple_masked_input();
        for addition in ["https://bad", "www.bad", "{property}", "<b>"] {
            let output = format!("{} {addition}", copy_preserving_output(&masked));
            assert!(
                matches!(
                    validate_masked_output(&masked, &output),
                    Err(ValidatorFailure::UnsafePlainText | ValidatorFailure::NovelEntity)
                ),
                "{addition} must be rejected"
            );
        }
    }

    #[test]
    fn restore_rejects_output_that_expands_beyond_the_display_cap() {
        let entity = "e".repeat(MAX_ENTITY_HINT_BYTES);
        let masked = mask_model_input(&entity, std::slice::from_ref(&entity));
        assert_eq!(
            restore_masked_output(&masked, "X1 X1 X1"),
            Err(ValidatorFailure::RestoredOutputTooLong)
        );
    }

    #[test]
    fn cache_key_changes_for_input_prompt_or_model_and_is_cache_key_shaped() {
        let base = rewrite_cache_key("masked X1", "plain-v1", "model-v1");
        assert_eq!(base.as_str().len(), 64);
        assert_ne!(base, rewrite_cache_key("masked X2", "plain-v1", "model-v1"));
        assert_ne!(base, rewrite_cache_key("masked X1", "plain-v2", "model-v1"));
        assert_ne!(base, rewrite_cache_key("masked X1", "plain-v1", "model-v2"));
    }

    fn finding_with_fact_text(text: &str) -> Finding {
        let mut facts = FactMap::new();
        facts.insert(
            FactKey::new("name").expect("valid key"),
            FactValue::Text(text.to_string()),
        );
        Finding::new(
            FindingKind::new("PB-R01").expect("valid kind"),
            Severity::Low,
            Subject::new(SubjectKind::Rule, text).expect("valid subject"),
            facts,
            UnixMillis(0),
            PlaybookReference::new("PB-R01").expect("valid playbook"),
        )
    }

    #[test]
    fn fact_and_subject_values_become_masking_hints() {
        let finding = finding_with_fact_text("secret-rule-name");
        let hints = entity_hints_for_finding(&finding);
        assert!(hints.iter().any(|hint| hint == "secret-rule-name"));
    }

    fn rendered_test_card_for(entity: &str) -> RenderedPlaybookCard {
        RenderedPlaybookCard {
            id: "PB-R01".to_string(),
            title: "Broad rule".to_string(),
            severity_hint: Severity::Low,
            fires_when: String::new(),
            not_when: String::new(),
            meaning: format!("This rule is broad and it never expires for {entity} on port 443."),
            why: "It can keep access open.".to_string(),
            consequence_labels: PlaybookGroup::RulesPolicy.consequence_labels(),
            if_allowed: String::new(),
            if_blocked: String::new(),
            if_ignored: String::new(),
            steps: Vec::new(),
            adjust: Vec::new(),
        }
    }

    fn rendered_test_card() -> RenderedPlaybookCard {
        rendered_test_card_for("secret-rule-name")
    }

    #[test]
    fn validated_rewrite_is_cached_by_masked_input_prompt_and_model_version() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        settings::set_model_enabled(&db, true);
        let finding = finding_with_fact_text("secret-rule-name");
        let card = rendered_test_card();
        let mut calls = 0_usize;
        let helper_inputs = std::cell::RefCell::new(Vec::new());
        let mut batch = RewriteBatch::new(
            &db,
            Box::new(|_db, masked_text, _prompt_version| {
                calls += 1;
                helper_inputs.borrow_mut().push(masked_text.to_string());
                Ok(masked_text.to_string())
            }),
        );
        let first = batch.rewrite_plain_words(&finding, &card);
        let second = batch.rewrite_plain_words(&finding, &card);
        let mut errors = Vec::new();
        let stats = batch.finish(&mut errors);
        assert!(first.ai_generated);
        assert!(second.ai_generated);
        assert_eq!(first.text, second.text);
        assert!(first.text.contains("secret-rule-name"));
        assert_eq!(calls, 1, "the second rewrite must be a cache hit");
        assert_eq!(stats.helper_attempts, 1);
        assert_eq!(stats.validation_successes, 1);
        assert_eq!(stats.cache_writes, 1);
        assert_eq!(stats.cache_hits, 1);
        assert!(errors.is_empty());
        let helper_inputs = helper_inputs.borrow();
        assert_eq!(helper_inputs.len(), 1);
        assert!(!helper_inputs[0].contains("secret-rule-name"));
        assert!(!helper_inputs[0].contains("443"));
        assert!(helper_inputs[0].contains('X'));
        drop(helper_inputs);

        let contract = super::super::model_package::embedded_contract().expect("contract valid");
        let source = format!("{} {}", card.meaning.trim(), card.why.trim());
        let masked = mask_model_input(&source, &entity_hints_for_finding(&finding));
        let key = rewrite_cache_key(
            masked.text(),
            &contract.prompt_version,
            &format!(
                "{}:{}:{}",
                contract.package_version,
                contract.model.revision,
                contract.quantization.quantization_type
            ),
        );
        let cached = store::cache_entry(&db, &key)
            .expect("cache lookup")
            .expect("validated rewrite is cached");
        assert!(!cached.text.contains("secret-rule-name"));
        assert!(cached.text.contains('X'));
    }

    #[test]
    fn masked_cache_output_restores_entities_for_the_current_finding() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        settings::set_model_enabled(&db, true);
        let first_finding = finding_with_fact_text("secret-rule-name");
        let second_finding = finding_with_fact_text("other-rule-name");
        let first_card = rendered_test_card_for("secret-rule-name");
        let second_card = rendered_test_card_for("other-rule-name");
        let mut calls = 0_usize;
        let mut batch = RewriteBatch::new(
            &db,
            Box::new(|_db, masked_text, _prompt_version| {
                calls += 1;
                Ok(masked_text.to_string())
            }),
        );
        let first = batch.rewrite_plain_words(&first_finding, &first_card);
        let second = batch.rewrite_plain_words(&second_finding, &second_card);
        let mut errors = Vec::new();
        let stats = batch.finish(&mut errors);
        assert_eq!(calls, 1);
        assert_eq!(stats.cache_hits, 1);
        assert!(first.text.contains("secret-rule-name"));
        assert!(second.text.contains("other-rule-name"));
        assert!(!second.text.contains("secret-rule-name"));
        assert!(errors.is_empty());
    }

    #[test]
    fn validator_failure_falls_back_without_caching_or_exposing_text() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        settings::set_model_enabled(&db, true);
        let finding = finding_with_fact_text("secret-rule-name");
        let card = rendered_test_card();
        let mut batch = RewriteBatch::new(
            &db,
            Box::new(|_db, _masked_text, _prompt_version| {
                Ok("completely different words".to_string())
            }),
        );
        let rewritten = batch.rewrite_plain_words(&finding, &card);
        let mut errors = Vec::new();
        let stats = batch.finish(&mut errors);
        assert!(!rewritten.ai_generated);
        assert_eq!(rewritten.text, card.meaning);
        assert_eq!(stats.validation_failures, 1);
        assert_eq!(stats.cache_writes, 0);
        assert!(errors.is_empty());
        let (failures, outcomes) = quality_window_counts(&db);
        assert_eq!((failures, outcomes), (1, 1));
    }

    #[test]
    fn input_rejection_skips_only_that_rewrite_without_marking_helper_failed() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        settings::set_model_enabled(&db, true);
        let finding = finding_with_fact_text("secret-rule-name");
        let card = rendered_test_card();
        let mut calls = 0_usize;
        let mut batch = RewriteBatch::new(
            &db,
            Box::new(|_db, masked_text, _prompt_version| {
                calls += 1;
                if calls == 1 {
                    Err(super::super::model_helper::HelperRewriteError::new(
                        "input rejected".to_string(),
                        true,
                    ))
                } else {
                    Ok(masked_text.to_string())
                }
            }),
        );
        assert!(!batch.rewrite_plain_words(&finding, &card).ai_generated);
        assert!(batch.rewrite_plain_words(&finding, &card).ai_generated);
        let mut errors = Vec::new();
        let stats = batch.finish(&mut errors);
        assert_eq!(calls, 2);
        assert_eq!(stats.input_rejections, 1);
        assert_eq!(stats.helper_failures, 0);
        assert_eq!(stats.validation_successes, 1);
        assert!(errors.is_empty());
        assert_eq!(quality_window_counts(&db), (0, 1));
    }

    #[test]
    fn production_rewrite_skips_capped_input_without_calling_the_helper() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        settings::set_model_enabled(&db, true);
        let finding = finding_with_fact_text("secret-rule-name");
        let mut card = rendered_test_card();
        card.meaning = format!("{} {}", card.meaning, "x".repeat(MAX_MODEL_INPUT_BYTES));
        let mut calls = 0_usize;
        let mut batch = RewriteBatch::new(
            &db,
            Box::new(|_db, masked_text, _prompt_version| {
                calls += 1;
                Ok(masked_text.to_string())
            }),
        );
        let rewritten = batch.rewrite_plain_words(&finding, &card);
        let mut errors = Vec::new();
        let stats = batch.finish(&mut errors);
        assert!(!rewritten.ai_generated);
        assert_eq!(calls, 0);
        assert_eq!(stats.helper_attempts, 0);
        assert_eq!(stats.skipped, 1);
        assert!(errors.is_empty());
    }

    #[test]
    fn proactive_helper_rewrites_are_capped_at_three_per_review_batch() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        settings::set_model_enabled(&db, true);
        let finding = finding_with_fact_text("secret-rule-name");
        let mut calls = 0_usize;
        let mut batch = RewriteBatch::new(
            &db,
            Box::new(|_db, masked_text, _prompt_version| {
                calls += 1;
                Ok(masked_text.to_string())
            }),
        );
        for intro in ["Alpha", "Beta", "Gamma", "Delta"] {
            let mut card = rendered_test_card();
            card.meaning =
                format!("{intro} never stays open for secret-rule-name without a review.");
            batch.rewrite_plain_words(&finding, &card);
        }
        let mut errors = Vec::new();
        let stats = batch.finish(&mut errors);
        assert_eq!(calls, MAX_PROACTIVE_REWRITES_PER_REVIEW);
        assert_eq!(stats.helper_attempts, MAX_PROACTIVE_REWRITES_PER_REVIEW);
        assert_eq!(
            stats.validation_successes,
            MAX_PROACTIVE_REWRITES_PER_REVIEW
        );
        assert_eq!(stats.skipped, 1);
        assert!(errors.is_empty());
    }

    #[test]
    fn rolling_window_disables_only_after_more_than_thirty_percent_of_twenty_fail() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        settings::set_model_enabled(&db, true);
        for _ in 0..13 {
            assert!(!record_validation_outcome(&db, true).quality_disabled);
        }
        for _ in 0..6 {
            assert!(!record_validation_outcome(&db, false).quality_disabled);
        }
        assert!(record_validation_outcome(&db, false).quality_disabled);
        assert!(!settings::model_enabled(&db));
        assert_eq!(
            settings::model_quality_disabled_note(&db),
            Some(settings::MODEL_QUALITY_DISABLED_MESSAGE.to_string())
        );
        settings::set_model_enabled(&db, true);
        assert_eq!(quality_window_counts(&db), (0, 0));
        assert_eq!(settings::model_quality_disabled_note(&db), None);
    }

    #[test]
    fn rolling_window_keeps_only_twenty_boolean_outcomes() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        for _ in 0..20 {
            record_validation_outcome(&db, false);
        }
        assert!(settings::model_quality_disabled_note(&db).is_some());
        settings::set_model_enabled(&db, true);
        for _ in 0..7 {
            assert!(!record_validation_outcome(&db, false).quality_disabled);
        }
        assert!(settings::model_enabled(&db));
        assert_eq!(quality_window_counts(&db), (7, 7));
    }
}
