//! DiskPulse Agent-Ready standalone normal-privilege headless CLI (`diskpulse-cli.exe`).

pub mod activity_probe;
pub mod agent_inspect;
pub mod agent_plan;
pub mod agent_report;
pub mod args;
pub mod engine;
pub mod output;
pub mod playbook;

use core_actions::autopilot_exit_codes;

use crate::agent_inspect::{
    execute_diff, execute_hotspots, execute_inspect, execute_large_files, execute_quarantine_list,
    execute_snapshot_create, execute_snapshots, execute_software, execute_summary, execute_tree,
};
use crate::agent_plan::{
    execute_apply, execute_plan, execute_quarantine_gc, execute_quarantine_purge,
};
use crate::agent_report::execute_report;
use crate::args::{help_text_for, parse_args, CliCommand};
use crate::engine::{
    execute_playbook_list, execute_playbook_preview, execute_playbook_validate, execute_preflight,
    execute_schedule_list, execute_schedule_run, execute_schedule_show, execute_schedule_validate,
    CliExecutionResult, CliRuntimeOverrides,
};

/// Dispatches CLI arguments using default production runtimes and prints stdout/stderr.
pub fn run_from_env_args() -> i32 {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let res = run_with_args(raw_args, &CliRuntimeOverrides::default());
    if !res.stdout.is_empty() {
        print!("{}", res.stdout);
        if !res.stdout.ends_with('\n') {
            println!();
        }
    }
    if !res.stderr.is_empty() {
        eprintln!("{}", res.stderr);
    }
    res.exit_code
}

/// Testable in-process entrypoint returning captured stdout, stderr, and deterministic exit code `0..5`.
pub fn run_with_args<I, S>(args: I, overrides: &CliRuntimeOverrides) -> CliExecutionResult
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let command = match parse_args(args) {
        Ok(cmd) => cmd,
        Err(err) => return CliExecutionResult::err(err.exit_code, err.message),
    };

    match command {
        CliCommand::Help(topic) => CliExecutionResult::ok(help_text_for(topic.as_deref())),
        CliCommand::Version => {
            CliExecutionResult::ok(format!("diskpulse-cli {}\n", env!("CARGO_PKG_VERSION")))
        }
        CliCommand::Summary(a) => execute_summary(&a, overrides),
        CliCommand::Report(a) => execute_report(&a, overrides),
        CliCommand::Tree(a) => execute_tree(&a, overrides),
        CliCommand::Hotspots(a) => execute_hotspots(&a, overrides),
        CliCommand::Inspect(a) => execute_inspect(&a, overrides),
        CliCommand::LargeFiles(a) => execute_large_files(&a, overrides),
        CliCommand::Software(a) => execute_software(&a, overrides),
        CliCommand::Snapshots(a) => execute_snapshots(&a),
        CliCommand::SnapshotCreate(a) => execute_snapshot_create(&a, overrides),
        CliCommand::Diff(a) => execute_diff(&a, overrides),
        CliCommand::QuarantineList(a) => execute_quarantine_list(&a, overrides),
        CliCommand::QuarantinePurge(a) => execute_quarantine_purge(&a, overrides),
        CliCommand::QuarantineGc(a) => execute_quarantine_gc(&a, overrides),
        CliCommand::Plan(a) => execute_plan(&a, overrides),
        CliCommand::Apply(a) => execute_apply(&a, overrides),
        CliCommand::Preflight(a) => execute_preflight(&a, overrides),
        CliCommand::ScheduleList(a) => execute_schedule_list(&a),
        CliCommand::ScheduleShow(a) => execute_schedule_show(&a),
        CliCommand::ScheduleValidate(a) => execute_schedule_validate(&a),
        CliCommand::ScheduleRun(a) => execute_schedule_run(&a, overrides),
        CliCommand::PlaybookList(a) => execute_playbook_list(&a),
        CliCommand::PlaybookValidate(a) => execute_playbook_validate(&a),
        CliCommand::PlaybookPreview(a) => execute_playbook_preview(&a, overrides),
    }
}

/// Re-exported deterministic exit code constants (`0..5`, Spec 10 §7.1).
pub mod exit_codes {
    pub use core_actions::autopilot_exit_codes::*;
}

/// Returns `true` when `code` is within the documented deterministic exit code contract `0..=5`.
pub const fn is_valid_exit_code(code: i32) -> bool {
    matches!(
        code,
        autopilot_exit_codes::SUCCESS
            | autopilot_exit_codes::INTERNAL_ERROR
            | autopilot_exit_codes::INVALID_ARGS
            | autopilot_exit_codes::POLICY_OR_GUARD_DENIED
            | autopilot_exit_codes::LOCK_BUSY_OR_UNAVAILABLE
            | autopilot_exit_codes::PARTIAL
    )
}
