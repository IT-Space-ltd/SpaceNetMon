mod adblock;
mod firewall;
#[cfg(target_os = "linux")]
mod firewall_prompt;
#[cfg(target_os = "linux")]
mod inet_destroy;
#[cfg(target_os = "linux")]
mod nfq_wait;
#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
mod quic;
mod server;
mod service;
mod state;
#[cfg(target_os = "linux")]
mod threat_hits;
#[cfg(feature = "tls-inspection")]
mod tls;
#[cfg(not(feature = "tls-inspection"))]
#[path = "tls_disabled.rs"]
mod tls;
#[cfg(feature = "tls-inspection")]
mod tls_proxy;
// Kept in feature-off builds as recovery/cleanup code: a feature-disabled
// daemon must still be able to remove redirection artifacts left behind by a
// feature-enabled binary. The disabled TLS manager never installs rules.
mod tls_redirect;
#[cfg(windows)]
mod win_service;

use snm_ipc::{IpcCommand, IpcResult};
use std::env;
use std::process::ExitCode;

fn usage() {
    eprintln!(
        "Space Net Monitor privileged daemon\n\
         Usage:\n\
           spacenetmond run                  Run the daemon in the foreground\n\
           spacenetmond status               Query daemon status as JSON\n\
           spacenetmond install              Install and start the OS service\n\
           spacenetmond uninstall            Stop and remove the OS service\n\
           spacenetmond disable-all          Idempotently remove all protection state\n\
           spacenetmond set-protection on|off\n\
           spacenetmond shutdown             Ask the running daemon to exit\n\
           spacenetmond hello                IPC connectivity check"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(command) = args.first().map(String::as_str) else {
        usage();
        return ExitCode::from(2);
    };

    let result = match command {
        "run" => run_daemon().map_err(|e| e.to_string()),
        "install" => service::install(),
        "uninstall" => service::uninstall(),
        "disable-all" | "--disable-all" => disable_all_command(),
        "status" => print_json_command(IpcCommand::Status),
        "hello" => print_json_command(IpcCommand::Hello {
            client: "spacenetmond-cli".into(),
        }),
        "shutdown" => print_json_command(IpcCommand::Shutdown),
        "adblock-status" => print_json_command(IpcCommand::AdblockStatus),
        "adblock" => match args.get(1).map(String::as_str) {
            Some("on") => print_json_command(IpcCommand::SetAdblockEnabled { enabled: true }),
            Some("off") => print_json_command(IpcCommand::SetAdblockEnabled { enabled: false }),
            _ => {
                usage();
                return ExitCode::from(2);
            }
        },
        "adblock-test" => match args.get(1) {
            Some(domain) => print_json_command(IpcCommand::TestDomain {
                domain: domain.clone(),
            }),
            None => {
                usage();
                return ExitCode::from(2);
            }
        },
        "import-adblock-list" => {
            if args.len() != 6 {
                usage();
                return ExitCode::from(2);
            }
            let Ok(list_id) = args[1].parse::<u32>() else {
                usage();
                return ExitCode::from(2);
            };
            match std::fs::read_to_string(&args[5]) {
                Ok(content) => print_json_command(IpcCommand::ReplaceAdblockList {
                    list_id,
                    name: args[2].clone(),
                    license: args[3].clone(),
                    category: String::new(),
                    url: (!args[4].is_empty() && args[4] != "-").then(|| args[4].clone()),
                    content,
                }),
                Err(e) => Err(format!("cannot read {}: {e}", args[5])),
            }
        }
        "set-protection" => match args.get(1).map(String::as_str) {
            Some("on") => print_json_command(IpcCommand::SetProtectionEnabled { enabled: true }),
            Some("off") => print_json_command(IpcCommand::SetProtectionEnabled { enabled: false }),
            _ => {
                usage();
                return ExitCode::from(2);
            }
        },
        "--help" | "-h" | "help" => {
            usage();
            return ExitCode::SUCCESS;
        }
        _ => {
            usage();
            return ExitCode::from(2);
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("spacenetmond: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(unix)]
fn run_daemon() -> std::io::Result<()> {
    let shutdown = server::Shutdown::new();
    let mut signals = signal_hook::iterator::Signals::new([
        signal_hook::consts::SIGTERM,
        signal_hook::consts::SIGINT,
    ])
    .map_err(std::io::Error::other)?;
    let signal_shutdown = shutdown.clone();
    std::thread::Builder::new()
        .name("snm-signals".into())
        .spawn(move || {
            for _ in signals.forever() {
                signal_shutdown.trigger();
            }
        })?;
    server::run_server_with_shutdown(Some(shutdown))
}

#[cfg(not(any(unix, windows)))]
fn run_daemon() -> std::io::Result<()> {
    server::run_server()
}

#[cfg(windows)]
fn run_daemon() -> std::io::Result<()> {
    const ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: i32 = 1063;
    match win_service::run() {
        Ok(()) => Ok(()),
        Err(windows_service::Error::Winapi(e))
            if e.raw_os_error() == Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) =>
        {
            server::run_server()
        }
        Err(e) => Err(std::io::Error::other(e.to_string())),
    }
}

fn print_json_command(command: IpcCommand) -> Result<(), String> {
    match snm_ipc::request(command).map_err(|e| format!("cannot connect to daemon: {e}"))? {
        IpcResult::Error { code, message } => Err(format!("daemon returned {code}: {message}")),
        result => {
            println!(
                "{}",
                serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?
            );
            Ok(())
        }
    }
}

fn disable_all_command() -> Result<(), String> {
    match snm_ipc::request(IpcCommand::DisableAll) {
        Ok(IpcResult::DisableReport(report)) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Ok(IpcResult::Error { code, message }) => Err(format!("daemon returned {code}: {message}")),
        Ok(_) => Err("daemon returned an unexpected disable-all response".into()),
        Err(connect_error) => {
            // Recovery must remain useful when the daemon cannot start. Phase 1
            // has no kernel/DNS objects, but the cleanup calls are intentionally
            // exercised here so later backends plug into the same recovery path.
            let mut warnings = Vec::new();
            warnings.push(format!(
                "daemon is not reachable; performed offline cleanup only: {connect_error}"
            ));
            let dns_removed = match snm_dns::remove_owned_dns_configuration() {
                Ok(mut cleanup_warnings) => {
                    warnings.append(&mut cleanup_warnings);
                    true
                }
                Err(e) => {
                    warnings.push(format!("DNS cleanup failed: {e}"));
                    false
                }
            };
            let tls_redirect_removed = match tls_redirect::clear_redirect() {
                Ok(()) => true,
                Err(e) => {
                    warnings.push(format!("TLS redirection cleanup failed: {e}"));
                    false
                }
            };
            let firewall_removed = match snm_fw::remove_owned_kernel_objects() {
                Ok(mut cleanup_warnings) => {
                    warnings.append(&mut cleanup_warnings);
                    true
                }
                Err(e) => {
                    warnings.push(format!("firewall cleanup failed: {e}"));
                    false
                }
            };
            let mut cfg = state::read_config().unwrap_or_default();
            cfg.protection_enabled = false;
            if let Err(e) = state::write_config_with_audit(
                &cfg,
                state::local_cli_actor(),
                "disable_all",
                "offline_recovery",
            ) {
                warnings.push(format!(
                    "could not persist disabled state and audit entry: {e}"
                ));
            }
            let report = snm_core::DisableReport {
                dns_removed,
                firewall_removed,
                kernel_objects_removed: dns_removed && firewall_removed && tls_redirect_removed,
                warnings,
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
            Ok(())
        }
    }
}
