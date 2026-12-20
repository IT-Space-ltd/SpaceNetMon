use std::error::Error;
use std::fmt::{Display, Formatter};

pub const PROMPT_VERSION: &str = "plain-v1";
pub const PROMPT_PREFIX: &str = "Rewrite in simple English: ";
pub const MAX_INPUT_TOKENS: usize = 300;
pub const MAX_OUTPUT_TOKENS: usize = snm_ai::protocol::MAX_OUTPUT_TOKENS as usize;
pub const MAX_UNKNOWN_TOKEN_PERCENT: f64 = 2.0;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PromptInputError {
    Empty,
    UnsupportedPromptVersion,
    NotPlainSentence,
}

impl Display for PromptInputError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => formatter.write_str("masked rewrite input is empty"),
            Self::UnsupportedPromptVersion => {
                formatter.write_str("masked rewrite input uses an unsupported prompt version")
            }
            Self::NotPlainSentence => {
                formatter.write_str("masked rewrite input is not one plain-sentence text block")
            }
        }
    }
}

impl Error for PromptInputError {}

pub fn render_prompt(masked_text: &str) -> Result<String, PromptInputError> {
    let trimmed = masked_text.trim();
    if trimmed.is_empty() {
        return Err(PromptInputError::Empty);
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '{' | '}' | '<' | '>' | '[' | ']' | '`'))
    {
        return Err(PromptInputError::NotPlainSentence);
    }
    Ok(format!("{PROMPT_PREFIX}{trimmed}"))
}

pub fn validate_prompt_input(masked_text: &str) -> Result<(), PromptInputError> {
    render_prompt(masked_text).map(|_| ())
}

pub fn ensure_prompt_version(prompt_version: &str) -> Result<(), PromptInputError> {
    if prompt_version == PROMPT_VERSION {
        Ok(())
    } else {
        Err(PromptInputError::UnsupportedPromptVersion)
    }
}

pub fn forms_immediate_repetition(generated: &[u32], next: u32) -> bool {
    let mut candidate = generated.to_vec();
    candidate.push(next);
    for unit in 1..=4usize {
        if candidate.len() < unit * 2 {
            continue;
        }
        let end = candidate.len();
        if candidate[end - unit..] == candidate[end - unit * 2..end - unit] {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_template_is_versioned_plain_text() {
        assert_eq!(PROMPT_VERSION, "plain-v1");
        assert_eq!(MAX_OUTPUT_TOKENS, 96);
        assert_eq!(
            render_prompt("This rule is broad.").expect("plain input renders"),
            "Rewrite in simple English: This rule is broad."
        );
    }

    #[test]
    fn prompt_rejects_markup_json_newlines_and_controls() {
        for input in [
            "line one\nline two",
            "uses {variable}",
            "uses <tag>",
            "uses [json]",
            "uses `markup`",
            "contains\ttab",
        ] {
            assert_eq!(
                render_prompt(input),
                Err(PromptInputError::NotPlainSentence),
                "input shape is rejected"
            );
        }
        assert_eq!(render_prompt("   "), Err(PromptInputError::Empty));
    }

    #[test]
    fn only_the_fixed_prompt_version_is_accepted() {
        assert!(ensure_prompt_version(PROMPT_VERSION).is_ok());
        assert_eq!(
            ensure_prompt_version("other-v1"),
            Err(PromptInputError::UnsupportedPromptVersion)
        );
    }

    #[test]
    fn repetition_guard_detects_immediate_loops() {
        assert!(!forms_immediate_repetition(&[1, 2, 3], 4));
        assert!(forms_immediate_repetition(&[1, 2, 3, 1, 2], 3));
        assert!(forms_immediate_repetition(&[9, 9, 9], 9));
        assert!(forms_immediate_repetition(&[4, 5, 6, 7, 4, 5, 6], 7));
        assert!(!forms_immediate_repetition(&[4, 5, 6, 8, 4, 5, 6], 7));
    }
}
