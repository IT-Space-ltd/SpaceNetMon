use crate::prompt::{
    MAX_INPUT_TOKENS, MAX_OUTPUT_TOKENS, MAX_UNKNOWN_TOKEN_PERCENT, ensure_prompt_version,
    forms_immediate_repetition, render_prompt,
};
use candle::{D, Device, Tensor};
use candle_transformers::models::quantized_t5 as t5;
use snm_ai::model::ModelPackage;
use snm_ai::protocol::{ERROR_ENGINE_UNAVAILABLE, ERROR_INPUT_REJECTED, ERROR_MODEL_CORRUPT};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::fs;
use std::time::Instant;
use tokenizers::Tokenizer;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenizerStats {
    pub total_tokens: usize,
    pub unknown_tokens: usize,
}

impl TokenizerStats {
    pub fn unknown_percent(&self) -> f64 {
        if self.total_tokens == 0 {
            0.0
        } else {
            self.unknown_tokens as f64 * 100.0 / self.total_tokens as f64
        }
    }
}

pub fn unknown_rate_exceeds_limit(stats: &TokenizerStats) -> bool {
    stats.unknown_percent() > MAX_UNKNOWN_TOKEN_PERCENT
}

pub fn unknown_token_stats(token_ids: &[u32], unknown_token_id: u32) -> TokenizerStats {
    TokenizerStats {
        total_tokens: token_ids.len(),
        unknown_tokens: token_ids
            .iter()
            .filter(|token_id| **token_id == unknown_token_id)
            .count(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EngineError {
    InputRejected(String),
    ModelCorrupt(String),
    EngineUnavailable(String),
}

impl EngineError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InputRejected(_) => ERROR_INPUT_REJECTED,
            Self::ModelCorrupt(_) => ERROR_MODEL_CORRUPT,
            Self::EngineUnavailable(_) => ERROR_ENGINE_UNAVAILABLE,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::InputRejected(message)
            | Self::ModelCorrupt(message)
            | Self::EngineUnavailable(message) => message,
        }
    }
}

impl Display for EngineError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message())
    }
}

impl Error for EngineError {}

fn corrupt(error: impl std::fmt::Display) -> EngineError {
    EngineError::ModelCorrupt(format!("model package cannot be loaded: {error}"))
}

fn inference(error: impl std::fmt::Display) -> EngineError {
    EngineError::EngineUnavailable(format!("candle T5 inference failed: {error}"))
}

fn input(error: impl std::fmt::Display) -> EngineError {
    EngineError::InputRejected(error.to_string())
}

fn validate_encoded_input(
    input_token_count: usize,
    stats: &TokenizerStats,
) -> Result<(), EngineError> {
    if input_token_count > MAX_INPUT_TOKENS {
        return Err(EngineError::InputRejected(format!(
            "rendered prompt is {input_token_count} tokens, over the {MAX_INPUT_TOKENS}-token input limit"
        )));
    }
    if unknown_rate_exceeds_limit(stats) {
        return Err(EngineError::InputRejected(format!(
            "rendered prompt has {:.2}% unknown tokens, over the {:.0}% limit",
            stats.unknown_percent(),
            MAX_UNKNOWN_TOKEN_PERCENT
        )));
    }
    Ok(())
}

fn greedy_next_token(logits: &Tensor) -> Result<u32, candle::Error> {
    logits.argmax(D::Minus1)?.to_scalar::<u32>()
}

fn validate_flan_t5_small_config(config_json: &serde_json::Value) -> Result<(), EngineError> {
    let expectations = [
        ("vocab_size", 32128_u64),
        ("d_model", 512),
        ("d_ff", 1024),
        ("num_layers", 8),
        ("num_decoder_layers", 8),
        ("num_heads", 6),
    ];
    for (key, expected) in expectations {
        if config_json.get(key).and_then(serde_json::Value::as_u64) != Some(expected) {
            return Err(EngineError::ModelCorrupt(format!(
                "model config does not match pinned FLAN-T5-small field {key}"
            )));
        }
    }
    if config_json
        .get("feed_forward_proj")
        .and_then(serde_json::Value::as_str)
        != Some("gated-gelu")
    {
        return Err(EngineError::ModelCorrupt(
            "model config is not the pinned gated-gelu FLAN-T5-small configuration".to_string(),
        ));
    }
    if config_json
        .get("tie_word_embeddings")
        .and_then(serde_json::Value::as_bool)
        != Some(false)
    {
        return Err(EngineError::ModelCorrupt(
            "model config is not the pinned untied FLAN-T5-small configuration".to_string(),
        ));
    }
    Ok(())
}

pub struct CandleT5Engine {
    tokenizer: Tokenizer,
    unknown_token_id: u32,
    config: t5::Config,
    model: t5::T5ForConditionalGeneration,
    device: Device,
}

impl CandleT5Engine {
    pub fn load(package: &ModelPackage) -> Result<Self, EngineError> {
        let config_text = fs::read_to_string(&package.config_path).map_err(corrupt)?;
        let config_json: serde_json::Value = serde_json::from_str(&config_text).map_err(corrupt)?;
        validate_flan_t5_small_config(&config_json)?;
        let mut config: t5::Config = serde_json::from_str(&config_text).map_err(corrupt)?;
        config.use_cache = true;
        let mut tokenizer = Tokenizer::from_file(&package.tokenizer_path).map_err(corrupt)?;
        tokenizer.with_padding(None);
        tokenizer.with_truncation(None).map_err(corrupt)?;
        let unknown_token_id = tokenizer.token_to_id("<unk>").ok_or_else(|| {
            EngineError::ModelCorrupt("tokenizer does not contain the T5 <unk> token".to_string())
        })?;
        let device = Device::Cpu;
        let var_builder =
            t5::VarBuilder::from_gguf(&package.model_path, &device).map_err(corrupt)?;
        let model = t5::T5ForConditionalGeneration::load(var_builder, &config).map_err(corrupt)?;
        Ok(Self {
            tokenizer,
            unknown_token_id,
            config,
            model,
            device,
        })
    }

    pub fn rewrite(
        &mut self,
        masked_text: &str,
        prompt_version: &str,
        max_output_tokens: usize,
    ) -> Result<GeneratedRewrite, EngineError> {
        ensure_prompt_version(prompt_version).map_err(input)?;
        if max_output_tokens == 0 || max_output_tokens > MAX_OUTPUT_TOKENS {
            return Err(EngineError::InputRejected(format!(
                "output token limit must be between 1 and {MAX_OUTPUT_TOKENS}"
            )));
        }
        let prompt = render_prompt(masked_text).map_err(input)?;
        let encoding = self
            .tokenizer
            .encode(prompt.as_str(), true)
            .map_err(inference)?;
        let input_ids = encoding.get_ids();
        let trimmed_masked_text = masked_text.trim();
        let source_encoding = self
            .tokenizer
            .encode(trimmed_masked_text, true)
            .map_err(inference)?;
        let stats = unknown_token_stats(source_encoding.get_ids(), self.unknown_token_id);
        validate_encoded_input(input_ids.len(), &stats)?;

        let started = Instant::now();
        let input_tensor = Tensor::new(input_ids, &self.device)
            .and_then(|tensor| tensor.unsqueeze(0))
            .map_err(inference)?;
        self.model.clear_kv_cache();
        let encoder_output = self.model.encode(&input_tensor).map_err(inference)?;
        let decoder_start = self
            .config
            .decoder_start_token_id
            .unwrap_or(self.config.pad_token_id) as u32;
        let mut decoder_sequence = vec![decoder_start];
        let mut generated = Vec::new();
        for index in 0..max_output_tokens {
            let decoder_input = if index == 0 {
                Tensor::new(decoder_sequence.as_slice(), &self.device)
            } else {
                let last = *decoder_sequence.last().ok_or_else(|| {
                    EngineError::EngineUnavailable(
                        "decoder sequence was empty during generation".to_string(),
                    )
                })?;
                Tensor::new(&[last], &self.device)
            }
            .and_then(|tensor| tensor.unsqueeze(0))
            .map_err(inference)?;
            let logits = self
                .model
                .decode(&decoder_input, &encoder_output)
                .and_then(|logits| logits.squeeze(0))
                .map_err(inference)?;
            let next_token = greedy_next_token(&logits).map_err(inference)?;
            if next_token as usize == self.config.eos_token_id {
                break;
            }
            if forms_immediate_repetition(&generated, next_token) {
                break;
            }
            decoder_sequence.push(next_token);
            generated.push(next_token);
        }
        if generated.is_empty() {
            return Err(EngineError::EngineUnavailable(
                "candle T5 generation ended before producing text".to_string(),
            ));
        }
        let text = self.tokenizer.decode(&generated, true).map_err(inference)?;
        let text = text.trim().to_string();
        if text.is_empty() {
            return Err(EngineError::EngineUnavailable(
                "candle T5 generation decoded to empty text".to_string(),
            ));
        }
        Ok(GeneratedRewrite {
            text,
            output_tokens: generated.len() as u32,
            input_tokens: input_ids.len() as u32,
            unknown_tokens: stats.unknown_tokens as u32,
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeneratedRewrite {
    pub text: String,
    pub output_tokens: u32,
    pub input_tokens: u32,
    pub unknown_tokens: u32,
    pub elapsed_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_token_rate_is_counted_as_token_share() {
        let stats = unknown_token_stats(&[3, 2, 4, 2, 5], 2);
        assert_eq!(stats.total_tokens, 5);
        assert_eq!(stats.unknown_tokens, 2);
        assert!((stats.unknown_percent() - 40.0).abs() < f64::EPSILON);
    }

    #[test]
    fn input_token_cap_is_strictly_enforced() {
        let clean = TokenizerStats {
            total_tokens: MAX_INPUT_TOKENS,
            unknown_tokens: 0,
        };
        assert!(validate_encoded_input(MAX_INPUT_TOKENS, &clean).is_ok());
        assert!(matches!(
            validate_encoded_input(MAX_INPUT_TOKENS + 1, &clean),
            Err(EngineError::InputRejected(_))
        ));
    }

    #[test]
    fn unknown_token_limit_is_strictly_over_two_percent() {
        assert!(!unknown_rate_exceeds_limit(&TokenizerStats {
            total_tokens: 100,
            unknown_tokens: 2,
        }));
        assert!(unknown_rate_exceeds_limit(&TokenizerStats {
            total_tokens: 99,
            unknown_tokens: 2,
        }));
    }

    #[test]
    fn pinned_config_shape_is_required() {
        let valid = serde_json::json!({
            "vocab_size": 32128,
            "d_model": 512,
            "d_ff": 1024,
            "num_layers": 8,
            "num_decoder_layers": 8,
            "num_heads": 6,
            "feed_forward_proj": "gated-gelu",
            "tie_word_embeddings": false
        });
        assert!(validate_flan_t5_small_config(&valid).is_ok());
        let invalid = serde_json::json!({
            "vocab_size": 32128,
            "d_model": 512,
            "d_ff": 2048,
            "num_layers": 6,
            "num_decoder_layers": 6,
            "num_heads": 8,
            "feed_forward_proj": "relu",
            "tie_word_embeddings": true
        });
        assert!(matches!(
            validate_flan_t5_small_config(&invalid),
            Err(EngineError::ModelCorrupt(_))
        ));
    }

    #[test]
    fn greedy_decoding_selects_the_highest_logit_without_sampling() {
        let logits = Tensor::new(&[0.1_f32, 4.5, -1.0, 2.0], &Device::Cpu)
            .expect("test logits tensor is created");
        assert_eq!(greedy_next_token(&logits).expect("argmax succeeds"), 1);
    }

    #[test]
    #[ignore]
    fn real_quantized_model_rewrites_deterministically() {
        let model_dir = std::env::var("SNM_AI_TEST_MODEL_DIR")
            .expect("set SNM_AI_TEST_MODEL_DIR to a manually provisioned model package");
        let package = snm_ai::model::inspect_model_package(std::path::Path::new(&model_dir))
            .expect("manual model package passes structural preflight");
        let mut engine = CandleT5Engine::load(&package).expect("real quantized T5 model loads");
        let input =
            "This firewall rule has not been used for many days. It may be broader than needed.";
        let first = engine
            .rewrite(input, crate::prompt::PROMPT_VERSION, MAX_OUTPUT_TOKENS)
            .expect("first real rewrite succeeds");
        let second = engine
            .rewrite(input, crate::prompt::PROMPT_VERSION, MAX_OUTPUT_TOKENS)
            .expect("second real rewrite succeeds");
        assert_eq!(first.text, second.text);
        assert!(first.output_tokens <= MAX_OUTPUT_TOKENS as u32);
        assert!(!first.text.is_empty());
    }
}
