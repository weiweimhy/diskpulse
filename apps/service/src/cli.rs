//! CLI parser and entrypoint for `DiskPulseSvc.exe` (Spec 07 §2.1).
//!
//! Supported modes:
//! - `--service` (SCM dispatcher; strictly rejects `--test-pipe`)
//! - `install --allowed-sid <sid> [--ui-exe <path>] [--volumes <C:,D:>] [--demand-start]`
//! - `uninstall [--purge-config]`
//! - `authorize-sid <sid>`
//! - `revoke-sid <sid>`
//! - `status`
//! - `--test-pipe <pipe_name> --client-pid <pid> --client-creation-ft <ft> --client-sid <sid> [--ui-exe <path>] [--data-dir <dir>]`

use std::path::PathBuf;

use core_protocol::{normalize_volume, IpcError, IpcErrorCode, SurgeDetectionConfig};

use crate::config::{
    authorize_sid_in_config, resolve_service_data_dir, revoke_sid_in_config, ServiceDataPaths,
};
use crate::scm::{
    install_service, query_service_status, restart_service_if_running, run_scm_service_dispatcher,
    uninstall_service, ServiceInstallOptions,
};
use crate::security::{validate_windows_sid, ClientImagePolicy};
use crate::server::{run_pipe_server_with_handle, ServiceServerConfig};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceCliCommand {
    RunAsScmService,
    Install(ServiceInstallOptions),
    Uninstall {
        purge_config: bool,
    },
    AuthorizeSid {
        sid: String,
    },
    RevokeSid {
        sid: String,
    },
    Status,
    TestPipe {
        pipe_name: String,
        client_pid: u32,
        client_creation_ft: u64,
        client_sid: String,
        ui_exe: Option<PathBuf>,
        data_dir: Option<PathBuf>,
    },
}

pub fn parse_cli_command<I, S>(args: I) -> Result<ServiceCliCommand, IpcError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let raw: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    if raw.is_empty() {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            "missing DiskPulseSvc subcommand (expected --service, install, uninstall, status, authorize-sid, or revoke-sid)",
        ));
    }

    match raw[0].as_str() {
        "--service" => {
            if raw.len() > 1 {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidRequest,
                    "--service does not accept additional test or override flags",
                ));
            }
            Ok(ServiceCliCommand::RunAsScmService)
        }
        "status" => {
            if raw.len() > 1 {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidRequest,
                    "status takes no additional arguments",
                ));
            }
            Ok(ServiceCliCommand::Status)
        }
        "install" => parse_install_args(&raw[1..]).map(ServiceCliCommand::Install),
        "uninstall" => parse_uninstall_args(&raw[1..]),
        "authorize-sid" => {
            if raw.len() != 2 {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidRequest,
                    "usage: authorize-sid <sid>",
                ));
            }
            validate_windows_sid(&raw[1])?;
            Ok(ServiceCliCommand::AuthorizeSid {
                sid: raw[1].clone(),
            })
        }
        "revoke-sid" => {
            if raw.len() != 2 {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidRequest,
                    "usage: revoke-sid <sid>",
                ));
            }
            validate_windows_sid(&raw[1])?;
            Ok(ServiceCliCommand::RevokeSid {
                sid: raw[1].clone(),
            })
        }
        "--test-pipe" => parse_test_pipe_args(&raw),
        other => Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            format!("unknown DiskPulseSvc argument or subcommand: '{other}'"),
        )),
    }
}

fn parse_install_args(args: &[String]) -> Result<ServiceInstallOptions, IpcError> {
    let mut allowed_sid: Option<String> = None;
    let mut ui_exe_path: Option<PathBuf> = None;
    let mut watched_volumes: Vec<String> = Vec::new();
    let mut demand_start = false;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--allowed-sid" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        "missing value for --allowed-sid",
                    )
                })?;
                validate_windows_sid(val)?;
                allowed_sid = Some(val.clone());
            }
            "--ui-exe" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    IpcError::new(IpcErrorCode::InvalidRequest, "missing value for --ui-exe")
                })?;
                ui_exe_path = Some(PathBuf::from(val));
            }
            "--volumes" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    IpcError::new(IpcErrorCode::InvalidRequest, "missing value for --volumes")
                })?;
                for part in val.split([',', ';']) {
                    let trimmed = part.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let norm = normalize_volume(trimmed).map_err(|_| {
                        IpcError::new(
                            IpcErrorCode::InvalidRequest,
                            format!("invalid volume '{trimmed}' in --volumes"),
                        )
                    })?;
                    watched_volumes.push(norm);
                }
            }
            "--demand-start" => {
                demand_start = true;
            }
            unknown => {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidRequest,
                    format!("unexpected install argument: '{unknown}'"),
                ));
            }
        }
        idx += 1;
    }

    let allowed_sid = allowed_sid.ok_or_else(|| {
        IpcError::new(
            IpcErrorCode::InvalidRequest,
            "install requires --allowed-sid <sid>",
        )
    })?;
    if watched_volumes.is_empty() {
        watched_volumes.push("C:".to_string());
    }

    Ok(ServiceInstallOptions {
        allowed_sid,
        ui_exe_path,
        watched_volumes,
        demand_start,
    })
}

fn parse_uninstall_args(args: &[String]) -> Result<ServiceCliCommand, IpcError> {
    let mut purge_config = false;
    for arg in args {
        match arg.as_str() {
            "--purge-config" => purge_config = true,
            unknown => {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidRequest,
                    format!("unexpected uninstall argument: '{unknown}'"),
                ));
            }
        }
    }
    Ok(ServiceCliCommand::Uninstall { purge_config })
}

fn parse_test_pipe_args(args: &[String]) -> Result<ServiceCliCommand, IpcError> {
    let mut pipe_name: Option<String> = None;
    let mut client_pid: Option<u32> = None;
    let mut client_creation_ft: Option<u64> = None;
    let mut client_sid: Option<String> = None;
    let mut ui_exe: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--service" => {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidRequest,
                    "--service cannot be combined with --test-pipe",
                ));
            }
            "--test-pipe" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        "missing value for --test-pipe",
                    )
                })?;
                pipe_name = Some(val.clone());
            }
            "--client-pid" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        "missing value for --client-pid",
                    )
                })?;
                let pid = val.parse::<u32>().map_err(|_| {
                    IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        format!("invalid --client-pid '{val}'"),
                    )
                })?;
                if pid == 0 {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        "--client-pid must be non-zero",
                    ));
                }
                client_pid = Some(pid);
            }
            "--client-creation-ft" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        "missing value for --client-creation-ft",
                    )
                })?;
                let ft = val.parse::<u64>().map_err(|_| {
                    IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        format!("invalid --client-creation-ft '{val}'"),
                    )
                })?;
                if ft == 0 {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        "--client-creation-ft must be non-zero",
                    ));
                }
                client_creation_ft = Some(ft);
            }
            "--client-sid" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        "missing value for --client-sid",
                    )
                })?;
                validate_windows_sid(val)?;
                client_sid = Some(val.clone());
            }
            "--ui-exe" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    IpcError::new(IpcErrorCode::InvalidRequest, "missing value for --ui-exe")
                })?;
                ui_exe = Some(PathBuf::from(val));
            }
            "--data-dir" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    IpcError::new(IpcErrorCode::InvalidRequest, "missing value for --data-dir")
                })?;
                data_dir = Some(PathBuf::from(val));
            }
            unknown => {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidRequest,
                    format!("unexpected --test-pipe argument: '{unknown}'"),
                ));
            }
        }
        idx += 1;
    }

    let pipe_name = pipe_name
        .ok_or_else(|| IpcError::new(IpcErrorCode::InvalidRequest, "missing --test-pipe"))?;
    let client_pid = client_pid
        .ok_or_else(|| IpcError::new(IpcErrorCode::InvalidRequest, "missing --client-pid"))?;
    let client_creation_ft = client_creation_ft.ok_or_else(|| {
        IpcError::new(IpcErrorCode::InvalidRequest, "missing --client-creation-ft")
    })?;
    let client_sid = client_sid
        .ok_or_else(|| IpcError::new(IpcErrorCode::InvalidRequest, "missing --client-sid"))?;

    Ok(ServiceCliCommand::TestPipe {
        pipe_name,
        client_pid,
        client_creation_ft,
        client_sid,
        ui_exe,
        data_dir,
    })
}

/// Executes the parsed CLI command for `DiskPulseSvc.exe`.
pub fn run_from_env_args() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = match parse_cli_command(&args) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("[DiskPulseSvc] CLI error: {err}");
            return 2;
        }
    };

    match execute_cli_command(cmd) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("[DiskPulseSvc] error: {err}");
            1
        }
    }
}

fn execute_cli_command(cmd: ServiceCliCommand) -> Result<(), IpcError> {
    match cmd {
        ServiceCliCommand::RunAsScmService => run_scm_service_dispatcher(),
        ServiceCliCommand::Install(opts) => {
            let status = install_service(opts)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&status).unwrap_or_default()
            );
            Ok(())
        }
        ServiceCliCommand::Uninstall { purge_config } => uninstall_service(purge_config),
        ServiceCliCommand::AuthorizeSid { sid } => {
            let paths = resolve_service_data_dir();
            let _ = authorize_sid_in_config(&paths, &sid, true)?;
            let _ = restart_service_if_running()?;
            Ok(())
        }
        ServiceCliCommand::RevokeSid { sid } => {
            let paths = resolve_service_data_dir();
            let _ = revoke_sid_in_config(&paths, &sid, true)?;
            let _ = restart_service_if_running()?;
            Ok(())
        }
        ServiceCliCommand::Status => {
            let status = query_service_status()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&status).unwrap_or_default()
            );
            Ok(())
        }
        ServiceCliCommand::TestPipe {
            pipe_name,
            client_pid,
            client_creation_ft,
            client_sid,
            ui_exe,
            data_dir,
        } => run_test_pipe_harness(
            pipe_name,
            client_pid,
            client_creation_ft,
            client_sid,
            ui_exe,
            data_dir,
        ),
    }
}

#[cfg(windows)]
fn run_test_pipe_harness(
    pipe_name: String,
    client_pid: u32,
    client_creation_ft: u64,
    client_sid: String,
    ui_exe: Option<PathBuf>,
    data_dir: Option<PathBuf>,
) -> Result<(), IpcError> {
    use crate::scm::resolve_default_ui_exe_beside;
    use crate::security::open_process_for_watch;

    let client_watch = open_process_for_watch(client_pid)?;
    let expected_exe = ui_exe.unwrap_or_else(|| {
        let current = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("."));
        resolve_default_ui_exe_beside(&current)
    });
    let data_paths = match data_dir {
        Some(dir) => ServiceDataPaths::from_root(dir),
        None => ServiceDataPaths::from_root(
            std::env::temp_dir().join(format!("diskpulse_svc_test_{}", std::process::id())),
        ),
    };

    let cfg = ServiceServerConfig {
        pipe_name,
        allowed_sids: vec![client_sid],
        image_policy: ClientImagePolicy::pinned_ui_and_sibling_cli(expected_exe),
        data_paths,
        enforce_data_acl: false,
        max_instances: core_protocol::MAX_SERVICE_PIPE_INSTANCES,
        watched_volumes: vec!["C:".to_string()],
        surge_rules: SurgeDetectionConfig::default(),
        enable_usn_journal_if_inactive: false,
        persist_config_updates: false,
        start_usn_monitor: false,
        pinned_client_pid: Some((client_pid, client_creation_ft)),
    };

    let handle = run_pipe_server_with_handle(cfg)?;
    // Wait until the test host process terminates (or stdin/exit).
    let _ = client_watch.wait_signaled(windows::Win32::System::Threading::INFINITE);
    handle.stop()
}

#[cfg(not(windows))]
fn run_test_pipe_harness(
    _pipe_name: String,
    _client_pid: u32,
    _client_creation_ft: u64,
    _client_sid: String,
    _ui_exe: Option<PathBuf>,
    _data_dir: Option<PathBuf>,
) -> Result<(), IpcError> {
    Err(IpcError::new(
        IpcErrorCode::InternalError,
        "--test-pipe is only supported on Windows",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_all_subcommands_and_rejects_mixed_service_test_pipe() {
        let sid = "S-1-5-21-3623811015-3361044348-30300820-1013";

        assert_eq!(
            parse_cli_command(["--service"]).unwrap(),
            ServiceCliCommand::RunAsScmService
        );
        assert_eq!(
            parse_cli_command(["status"]).unwrap(),
            ServiceCliCommand::Status
        );
        assert_eq!(
            parse_cli_command(["uninstall", "--purge-config"]).unwrap(),
            ServiceCliCommand::Uninstall { purge_config: true }
        );

        let install = parse_cli_command([
            "install",
            "--allowed-sid",
            sid,
            "--volumes",
            "c:,D:\\",
            "--demand-start",
        ])
        .unwrap();
        assert_eq!(
            install,
            ServiceCliCommand::Install(ServiceInstallOptions {
                allowed_sid: sid.to_string(),
                ui_exe_path: None,
                watched_volumes: vec!["C:".to_string(), "D:".to_string()],
                demand_start: true,
            })
        );

        // --service MUST strictly reject --test-pipe or any extra args
        assert!(
            parse_cli_command(["--service", "--test-pipe", r"\\.\pipe\DiskPulse.Test"]).is_err()
        );
        assert!(
            parse_cli_command(["--test-pipe", r"\\.\pipe\DiskPulse.Test", "--service"]).is_err()
        );
    }
}
