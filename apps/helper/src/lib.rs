//! V1 on-demand privileged Helper (`diskpulse-helper.exe`) and [`core_protocol::PrivilegedBackend`]
//! Named Pipe IPC implementation for DiskPulse.
//!
//! Architecture & security guarantees (Spec 03):
//! - Cryptographically random Named Pipe per session (`BCryptGenRandom` 128-bit nonce).
//! - Single-instance, non-remote pipe (`FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS`)
//!   protected by a strict SDDL DACL + Medium Mandatory Integrity Label (`S:(ML;;NW;;;ME)`).
//! - Pre-I/O 3-layer server-side verification (client PID + `CreationTime` + primary token SID).
//! - Kernel-level client-side server PID binding (`GetNamedPipeServerProcessId == GetProcessId(hProcess)`).
//! - Explicit interactive [`core_protocol::UserContext`] passed on every request (zero elevated
//!   account profile or `HKCU` mismatch).
//! - Short idle timeout reuse (`30..=1800s`, default `300s`), UI process handle lifetime binding
//!   (auto-exit on UI crash), and explicit `Shutdown` privilege release.

pub mod client;
pub mod pipe;
pub mod security;
pub mod server;
pub mod volumes;

pub use client::{
    resolve_helper_executable, DirectProcessLauncher, HelperClientConfig, HelperLaunchSpec,
    HelperLauncher, LaunchedHelperProcess, OnDemandHelperBackend, RunAsLauncher, HELPER_EXE_NAME,
};
pub use security::{
    build_helper_pipe_sddl, collect_current_user_context, generate_csprng_bytes,
    generate_helper_pipe_name, is_current_process_elevated, query_current_process_creation_time,
    query_current_process_sid, query_process_creation_and_sid, query_process_creation_time,
    validate_windows_sid,
};
pub use server::{parse_cli_args, run_server, HelperServerConfig, ServerExitReason};
pub use volumes::list_local_volumes;
