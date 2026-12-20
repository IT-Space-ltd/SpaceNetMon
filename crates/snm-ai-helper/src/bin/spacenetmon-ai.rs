#[path = "spacenetmon-ai/isolation.rs"]
mod isolation;
#[path = "spacenetmon-ai/runtime.rs"]
mod runtime;

use runtime::{DEFAULT_IDLE_TIMEOUT, HelperConfig, run_stdio_helper};
use std::path::PathBuf;
use std::time::Duration;

fn usage(program: &str) -> String {
    format!(
        "usage: {program} --model-dir <path> [--threads <1..{}>] [--idle-timeout-seconds <seconds>]",
        snm_ai::max_configurable_threads()
    )
}

fn parse_args() -> Result<Option<HelperConfig>, String> {
    let mut args = std::env::args();
    let program = args.next().unwrap_or_else(|| "spacenetmon-ai".to_string());
    let mut model_dir = None;
    let mut threads = 1_usize;
    let mut idle_timeout = DEFAULT_IDLE_TIMEOUT;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(None),
            "--model-dir" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--model-dir requires a path".to_string())?;
                model_dir = Some(PathBuf::from(value));
            }
            "--threads" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--threads requires a number".to_string())?;
                threads = value
                    .parse::<usize>()
                    .map_err(|_| format!("--threads must be a positive integer, got {value:?}"))?;
            }
            "--idle-timeout-seconds" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--idle-timeout-seconds requires a number".to_string())?;
                let seconds = value.parse::<u64>().map_err(|_| {
                    format!("--idle-timeout-seconds must be a positive integer, got {value:?}")
                })?;
                idle_timeout = Duration::from_secs(seconds);
            }
            unknown => return Err(format!("unknown argument {unknown:?}")),
        }
    }
    let Some(model_dir) = model_dir else {
        return Err(format!("missing required --model-dir\n{}", usage(&program)));
    };
    let config = HelperConfig {
        model_dir,
        threads,
        idle_timeout,
    };
    config.validate()?;
    Ok(Some(config))
}

fn configure_candle_thread_environment(threads: usize) {
    let value = threads.to_string();
    // SAFETY: this runs in the helper entry point before the runtime creates
    // its input thread or any candle worker pool, so no other thread can be
    // concurrently reading or writing the process environment.
    unsafe {
        std::env::set_var("CANDLE_NUM_THREADS", &value);
        std::env::set_var("RAYON_NUM_THREADS", &value);
    }
}

fn main() {
    match parse_args() {
        Ok(Some(config)) => {
            configure_candle_thread_environment(config.threads);
            std::process::exit(run_stdio_helper(config))
        }
        Ok(None) => {
            eprintln!("{}", usage("spacenetmon-ai"));
        }
        Err(error) => {
            eprintln!("spacenetmon-ai argument error: {error}");
            std::process::exit(64);
        }
    }
}
