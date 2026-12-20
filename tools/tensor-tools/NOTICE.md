# candle tensor-tools build notice

`src/main.rs` is copied from huggingface/candle `tensor-tools` at upstream
revision `59f8e903ca80a32ea7f8514b39748fc979e69e82` (candle 0.11.1), with the
local explanatory header and a minimal tensor/metadata-name sorting patch that
makes GGUF byte output reproducible; upstream iteration over hash maps is
process-seed dependent. Upstream license: MIT OR Apache-2.0. This project
redistributes the copied file under the Apache-2.0 option; the complete
Apache-2.0 text is in `LICENSE-APACHE`.

This utility is maintainer-only build tooling used to reproduce the optional
Assistant model artifact. It is not linked into Space Net Monitor or
`spacenetmon-ai`.
