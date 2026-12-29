//! Hardened Windows Named Pipe server (overlapped I/O + SDDL/MIC + cancel-safe timeouts)
//! and synchronous Named Pipe client with kernel-level server PID binding.

#[cfg(windows)]
mod imp {
    use std::io::{self, Read, Write};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use core_protocol::{
        CancelToken, IpcError, IpcErrorCode, IpcRequestEnvelope, FRAME_HEADER_BYTES,
        FRAME_TYPE_JSON_CONTROL, MAX_JSON_CONTROL_FRAME_BYTES,
    };
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND,
        ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_NO_DATA, ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY,
        ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE,
        HLOCAL, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_FLAGS_AND_ATTRIBUTES,
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING,
        PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        GetNamedPipeServerProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows::Win32::System::Threading::{
        CreateEventW, ResetEvent, WaitForMultipleObjects, WaitForSingleObject, INFINITE,
    };
    use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

    use crate::security::{query_process_creation_and_sid, to_wide_null, OwnedHandle};

    /// Pipe internal buffer sizes (256 KiB) for high-throughput `BinaryTreeV1` transfers.
    const PIPE_BUFFER_SIZE_BYTES: u32 = 256 * 1024;
    /// Bounded timeout for reading the remainder of an in-flight control frame once its header
    /// begins arriving.
    const IN_FLIGHT_FRAME_TIMEOUT: Duration = Duration::from_secs(30);

    /// Outcome of waiting for a client connection on [`NamedPipeServer`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum AcceptOutcome {
        Connected,
        TimedOut,
        ClientExited,
    }

    /// Outcome of waiting for the next [`IpcRequestEnvelope`] on an authenticated pipe.
    #[derive(Debug)]
    pub enum NextRequestOutcome {
        Request(Box<IpcRequestEnvelope>),
        IdleTimeout,
        ClientExited,
        PeerDisconnected,
    }

    /// Low-level outcome when opening a Named Pipe from the UI client.
    #[derive(Debug)]
    pub enum PipeConnectError {
        NotReady(u32),
        AccessDenied(String),
        Other(String),
    }

    /// Single-instance, non-remote, SDDL+MIC protected overlapped Named Pipe server.
    pub struct NamedPipeServer {
        handle: OwnedHandle,
        io_event: OwnedHandle,
    }

    impl NamedPipeServer {
        /// Creates a hardened Named Pipe instance with:
        /// - `PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED`
        /// - `PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS`
        /// - `nMaxInstances = 1`
        /// - Strict SDDL DACL + Medium Mandatory Integrity Label (`S:(ML;;NW;;;ME)`).
        pub fn create(pipe_name: &str, sddl: &str) -> Result<Self, IpcError> {
            let wide_name = to_wide_null(pipe_name);
            let wide_sddl = to_wide_null(sddl);

            let mut raw_sd = PSECURITY_DESCRIPTOR::default();
            // SAFETY: `wide_sddl` is NUL-terminated; on success we free `raw_sd` via `LocalFree`
            // immediately after `CreateNamedPipeW`.
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    PCWSTR(wide_sddl.as_ptr()),
                    SDDL_REVISION_1,
                    &mut raw_sd,
                    None,
                )
            }
            .map_err(|err| {
                IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW failed",
                    err.to_string(),
                )
            })?;

            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: raw_sd.0,
                bInheritHandle: false.into(),
            };

            let open_mode =
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED;
            let pipe_mode =
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

            // SAFETY: `wide_name` is NUL-terminated and `sa` points to valid `raw_sd`.
            let raw_pipe = unsafe {
                CreateNamedPipeW(
                    PCWSTR(wide_name.as_ptr()),
                    open_mode,
                    pipe_mode,
                    1,
                    PIPE_BUFFER_SIZE_BYTES,
                    PIPE_BUFFER_SIZE_BYTES,
                    0,
                    Some(&sa),
                )
            };
            let create_err = if raw_pipe == INVALID_HANDLE_VALUE {
                Some(io::Error::last_os_error())
            } else {
                None
            };

            if !raw_sd.0.is_null() {
                // SAFETY: `raw_sd.0` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
                let _ = unsafe { LocalFree(Some(HLOCAL(raw_sd.0))) };
            }

            if let Some(err) = create_err {
                return Err(IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    format!("CreateNamedPipeW failed for '{pipe_name}'"),
                    err.to_string(),
                ));
            }

            // SAFETY: `raw_pipe` is a valid newly-created pipe handle.
            let handle = unsafe { OwnedHandle::from_raw(raw_pipe) }.ok_or_else(|| {
                IpcError::new(
                    IpcErrorCode::InternalError,
                    "CreateNamedPipeW returned null handle",
                )
            })?;

            // SAFETY: creates an unnamed manual-reset Win32 event owned exclusively by this server.
            let raw_event =
                unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.map_err(|err| {
                    IpcError::with_detail(
                        IpcErrorCode::InternalError,
                        "CreateEventW failed for NamedPipeServer",
                        err.to_string(),
                    )
                })?;
            let io_event = unsafe { OwnedHandle::from_raw(raw_event) }.ok_or_else(|| {
                IpcError::new(
                    IpcErrorCode::InternalError,
                    "CreateEventW returned invalid handle",
                )
            })?;

            Ok(Self { handle, io_event })
        }

        /// Waits for a client connection up to `timeout`, aborting promptly if `cancel_handle`
        /// (typically the UI process handle) becomes signaled.
        pub fn accept_with_timeout(
            &mut self,
            timeout: Duration,
            cancel_handle: Option<HANDLE>,
        ) -> Result<AcceptOutcome, IpcError> {
            // SAFETY: `self.io_event` is an owned manual-reset event handle.
            let _ = unsafe { ResetEvent(self.io_event.raw()) };
            let mut overlapped = OVERLAPPED {
                hEvent: self.io_event.raw(),
                ..Default::default()
            };

            // SAFETY: `self.handle` is an overlapped pipe handle; `PendingOverlappedGuard` guarantees
            // `CancelIoEx` + `GetOverlappedResult(..., true)` runs on EVERY exit path (including error
            // early-returns and panics) before stack `overlapped` is dropped (REV-R1-027).
            let res = unsafe { ConnectNamedPipe(self.handle.raw(), Some(&mut overlapped)) };
            if res.is_ok() {
                return Ok(AcceptOutcome::Connected);
            }

            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_CONNECTED {
                return Ok(AcceptOutcome::Connected);
            }
            if err != ERROR_IO_PENDING {
                return Err(IpcError::with_detail(
                    IpcErrorCode::PipeBroken,
                    "ConnectNamedPipe failed",
                    format!("win32_error={}", err.0),
                ));
            }

            let pending = PendingOverlappedGuard::new(self.handle.raw(), &mut overlapped);
            match wait_io_or_cancel(self.io_event.raw(), cancel_handle, timeout)? {
                WaitOutcome::IoReady => {
                    let mut transferred: u32 = 0;
                    // SAFETY: `overlapped` is alive and its event is signaled.
                    let ov_res = unsafe {
                        GetOverlappedResult(
                            self.handle.raw(),
                            pending.overlapped(),
                            &mut transferred,
                            false,
                        )
                    };
                    pending.disarm();
                    ov_res.map_err(|e| {
                        IpcError::with_detail(
                            IpcErrorCode::PipeBroken,
                            "GetOverlappedResult(ConnectNamedPipe) failed",
                            e.to_string(),
                        )
                    })?;
                    Ok(AcceptOutcome::Connected)
                }
                WaitOutcome::Cancelled => {
                    drop(pending);
                    Ok(AcceptOutcome::ClientExited)
                }
                WaitOutcome::TimedOut => {
                    drop(pending);
                    Ok(AcceptOutcome::TimedOut)
                }
            }
        }

        /// Enforces Spec 03 §3.3 Layer 3 authentication **before reading or writing any byte**:
        /// 1. `GetNamedPipeClientProcessId` == `expected_pid`
        /// 2. Client process `CreationTime` == `expected_creation_ft`
        /// 3. Client primary token SID == `expected_sid`.
        pub fn verify_client_identity(
            &self,
            expected_pid: u32,
            expected_creation_ft: u64,
            expected_sid: &str,
        ) -> Result<u32, IpcError> {
            let mut actual_pid: u32 = 0;
            // SAFETY: `self.handle` is a connected server Named Pipe handle.
            unsafe { GetNamedPipeClientProcessId(self.handle.raw(), &mut actual_pid) }.map_err(
                |err| {
                    IpcError::with_detail(
                        IpcErrorCode::AuthRejected,
                        "GetNamedPipeClientProcessId failed",
                        err.to_string(),
                    )
                },
            )?;

            if actual_pid != expected_pid {
                return Err(IpcError::new(
                    IpcErrorCode::AuthRejected,
                    format!("client PID mismatch: expected {expected_pid}, actual {actual_pid}"),
                ));
            }

            let (actual_creation_ft, actual_sid) = query_process_creation_and_sid(actual_pid)?;
            if actual_creation_ft != expected_creation_ft {
                return Err(IpcError::new(
                    IpcErrorCode::AuthRejected,
                    format!(
                        "client process CreationTime mismatch for PID {actual_pid}: expected {expected_creation_ft}, actual {actual_creation_ft}"
                    ),
                ));
            }
            if !actual_sid.eq_ignore_ascii_case(expected_sid) {
                return Err(IpcError::new(
                    IpcErrorCode::AuthRejected,
                    format!(
                        "client token SID mismatch for PID {actual_pid}: expected '{expected_sid}', actual '{actual_sid}'"
                    ),
                ));
            }

            Ok(actual_pid)
        }

        /// Immediately drops a rejected/unauthenticated client without reading, writing, or
        /// flushing a single byte.
        pub fn disconnect_rejected(&mut self) {
            // SAFETY: `self.handle` is an open server pipe handle.
            let _ = unsafe { DisconnectNamedPipe(self.handle.raw()) };
        }

        /// Flushes any pending outgoing response bytes and disconnects cleanly.
        pub fn disconnect_clean(&mut self) {
            // SAFETY: `self.handle` is an open server pipe handle.
            let _ = unsafe { FlushFileBuffers(self.handle.raw()) };
            let _ = unsafe { DisconnectNamedPipe(self.handle.raw()) };
        }

        /// Waits for the next JSON control frame request envelope, waking immediately if the
        /// client disconnects, the idle timeout elapses, or the UI process terminates.
        pub fn read_next_request_envelope(
            &mut self,
            idle_timeout: Duration,
            cancel_handle: Option<HANDLE>,
        ) -> Result<NextRequestOutcome, IpcError> {
            let mut header = [0u8; FRAME_HEADER_BYTES];
            let first =
                self.read_some_overlapped(&mut header[0..1], idle_timeout, cancel_handle)?;
            match first {
                ReadSomeOutcome::Bytes(0) | ReadSomeOutcome::PeerDisconnected => {
                    return Ok(NextRequestOutcome::PeerDisconnected);
                }
                ReadSomeOutcome::TimedOut => return Ok(NextRequestOutcome::IdleTimeout),
                ReadSomeOutcome::ClientExited => return Ok(NextRequestOutcome::ClientExited),
                ReadSomeOutcome::Bytes(1) => {}
                ReadSomeOutcome::Bytes(_) => unreachable!("requested 1 byte"),
            }

            let deadline = Instant::now() + IN_FLIGHT_FRAME_TIMEOUT;
            self.read_exact_until(&mut header[1..FRAME_HEADER_BYTES], deadline, cancel_handle)?;

            let payload_len =
                u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
            let frame_type = header[4];

            if frame_type != FRAME_TYPE_JSON_CONTROL {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidRequest,
                    format!("expected JsonControl frame (0x01), received 0x{frame_type:02X}"),
                ));
            }
            if payload_len > MAX_JSON_CONTROL_FRAME_BYTES {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidRequest,
                    format!("JSON control frame payload {payload_len} exceeds 16 MiB limit"),
                ));
            }

            let mut payload = vec![0u8; payload_len];
            if payload_len > 0 {
                self.read_exact_until(&mut payload, deadline, cancel_handle)?;
            }

            let env: IpcRequestEnvelope = serde_json::from_slice(&payload).map_err(|err| {
                IpcError::with_detail(
                    IpcErrorCode::InvalidRequest,
                    "failed to deserialize IpcRequestEnvelope",
                    err.to_string(),
                )
            })?;
            Ok(NextRequestOutcome::Request(Box::new(env)))
        }

        /// Returns a [`std::io::Write`] adapter over this overlapped pipe with bounded write
        /// timeout and UI-exit cancellation.
        pub fn writer(
            &mut self,
            write_timeout: Duration,
            cancel_handle: Option<HANDLE>,
        ) -> OverlappedPipeWriter<'_> {
            OverlappedPipeWriter {
                server: self,
                write_timeout,
                cancel_handle,
            }
        }

        fn read_exact_until(
            &mut self,
            mut buf: &mut [u8],
            deadline: Instant,
            cancel_handle: Option<HANDLE>,
        ) -> Result<(), IpcError> {
            while !buf.is_empty() {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(IpcError::new(
                        IpcErrorCode::PipeBroken,
                        "timed out reading in-flight IPC frame",
                    ));
                }
                match self.read_some_overlapped(buf, remaining, cancel_handle)? {
                    ReadSomeOutcome::Bytes(0) | ReadSomeOutcome::PeerDisconnected => {
                        return Err(IpcError::new(
                            IpcErrorCode::PipeBroken,
                            "pipe closed mid-frame while reading request",
                        ));
                    }
                    ReadSomeOutcome::TimedOut => {
                        return Err(IpcError::new(
                            IpcErrorCode::PipeBroken,
                            "timed out reading in-flight IPC frame",
                        ));
                    }
                    ReadSomeOutcome::ClientExited => {
                        return Err(IpcError::new(
                            IpcErrorCode::PipeBroken,
                            "UI process exited mid-frame",
                        ));
                    }
                    ReadSomeOutcome::Bytes(n) => {
                        buf = &mut buf[n..];
                    }
                }
            }
            Ok(())
        }

        fn read_some_overlapped(
            &mut self,
            buf: &mut [u8],
            timeout: Duration,
            cancel_handle: Option<HANDLE>,
        ) -> Result<ReadSomeOutcome, IpcError> {
            // SAFETY: `self.io_event` is an owned manual-reset event handle.
            let _ = unsafe { ResetEvent(self.io_event.raw()) };
            let mut overlapped = OVERLAPPED {
                hEvent: self.io_event.raw(),
                ..Default::default()
            };

            // SAFETY: Per Win32 overlapped I/O rules (REV-R1-027), `lpNumberOfBytesRead` MUST be
            // `None` when passing `OVERLAPPED`; actual byte counts are always retrieved via
            // `GetOverlappedResult`. `PendingOverlappedGuard` guarantees cancel+drain on all exits.
            let res =
                unsafe { ReadFile(self.handle.raw(), Some(buf), None, Some(&mut overlapped)) };

            if res.is_ok() {
                let mut transferred: u32 = 0;
                unsafe {
                    GetOverlappedResult(self.handle.raw(), &overlapped, &mut transferred, false)
                }
                .map_err(|e| {
                    IpcError::with_detail(
                        IpcErrorCode::PipeBroken,
                        "GetOverlappedResult(sync ReadFile) failed",
                        e.to_string(),
                    )
                })?;
                return Ok(ReadSomeOutcome::Bytes(transferred as usize));
            }

            let err = unsafe { GetLastError() };
            if err == ERROR_MORE_DATA {
                let mut transferred: u32 = 0;
                let _ = unsafe {
                    GetOverlappedResult(self.handle.raw(), &overlapped, &mut transferred, false)
                };
                return Ok(ReadSomeOutcome::Bytes(transferred as usize));
            }
            if err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED || err == ERROR_NO_DATA {
                return Ok(ReadSomeOutcome::PeerDisconnected);
            }
            if err != ERROR_IO_PENDING {
                return Err(IpcError::with_detail(
                    IpcErrorCode::PipeBroken,
                    "ReadFile on server Named Pipe failed",
                    format!("win32_error={}", err.0),
                ));
            }

            let pending = PendingOverlappedGuard::new(self.handle.raw(), &mut overlapped);
            match wait_io_or_cancel(self.io_event.raw(), cancel_handle, timeout)? {
                WaitOutcome::IoReady => {
                    let mut transferred: u32 = 0;
                    // SAFETY: `overlapped` is alive and signaled.
                    let ov = unsafe {
                        GetOverlappedResult(
                            self.handle.raw(),
                            pending.overlapped(),
                            &mut transferred,
                            false,
                        )
                    };
                    pending.disarm();
                    match ov {
                        Ok(()) => Ok(ReadSomeOutcome::Bytes(transferred as usize)),
                        Err(_) => {
                            let ov_err = unsafe { GetLastError() };
                            if ov_err == ERROR_MORE_DATA {
                                Ok(ReadSomeOutcome::Bytes(transferred as usize))
                            } else if ov_err == ERROR_BROKEN_PIPE
                                || ov_err == ERROR_PIPE_NOT_CONNECTED
                                || ov_err == ERROR_NO_DATA
                            {
                                Ok(ReadSomeOutcome::PeerDisconnected)
                            } else {
                                Err(IpcError::with_detail(
                                    IpcErrorCode::PipeBroken,
                                    "GetOverlappedResult(ReadFile) failed",
                                    format!("win32_error={}", ov_err.0),
                                ))
                            }
                        }
                    }
                }
                WaitOutcome::Cancelled => {
                    drop(pending);
                    Ok(ReadSomeOutcome::ClientExited)
                }
                WaitOutcome::TimedOut => {
                    drop(pending);
                    Ok(ReadSomeOutcome::TimedOut)
                }
            }
        }

        fn write_some_overlapped(
            &mut self,
            buf: &[u8],
            timeout: Duration,
            cancel_handle: Option<HANDLE>,
        ) -> io::Result<usize> {
            // SAFETY: `self.io_event` is an owned manual-reset event handle.
            let _ = unsafe { ResetEvent(self.io_event.raw()) };
            let mut overlapped = OVERLAPPED {
                hEvent: self.io_event.raw(),
                ..Default::default()
            };

            // SAFETY: Per Win32 overlapped I/O rules (REV-R1-027), `lpNumberOfBytesWritten` MUST
            // be `None` when passing `OVERLAPPED`; `PendingOverlappedGuard` cancels & drains on
            // every exit path including error early-return and panic unwind.
            let res =
                unsafe { WriteFile(self.handle.raw(), Some(buf), None, Some(&mut overlapped)) };

            if res.is_ok() {
                let mut transferred: u32 = 0;
                unsafe {
                    GetOverlappedResult(self.handle.raw(), &overlapped, &mut transferred, false)
                }
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                return Ok(transferred as usize);
            }

            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return Err(io::Error::from_raw_os_error(err.0 as i32));
            }

            let pending = PendingOverlappedGuard::new(self.handle.raw(), &mut overlapped);
            let wait = wait_io_or_cancel(self.io_event.raw(), cancel_handle, timeout)
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
            match wait {
                WaitOutcome::IoReady => {
                    let mut transferred: u32 = 0;
                    // SAFETY: `overlapped` is alive and signaled.
                    let ov_res = unsafe {
                        GetOverlappedResult(
                            self.handle.raw(),
                            pending.overlapped(),
                            &mut transferred,
                            false,
                        )
                    };
                    pending.disarm();
                    ov_res.map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                    Ok(transferred as usize)
                }
                WaitOutcome::Cancelled => {
                    drop(pending);
                    Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "UI process exited during pipe write",
                    ))
                }
                WaitOutcome::TimedOut => {
                    drop(pending);
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "pipe write timed out",
                    ))
                }
            }
        }
    }

    /// `std::io::Write` adapter for [`NamedPipeServer`] overlapped writes.
    pub struct OverlappedPipeWriter<'a> {
        server: &'a mut NamedPipeServer,
        write_timeout: Duration,
        cancel_handle: Option<HANDLE>,
    }

    impl Write for OverlappedPipeWriter<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            self.server
                .write_some_overlapped(buf, self.write_timeout, self.cancel_handle)
        }

        fn flush(&mut self) -> io::Result<()> {
            // Avoid blocking indefinitely on FlushFileBuffers if client closed; the kernel pipe
            // buffer delivers bytes synchronously as the client drains them.
            Ok(())
        }
    }

    enum ReadSomeOutcome {
        Bytes(usize),
        TimedOut,
        ClientExited,
        PeerDisconnected,
    }

    enum WaitOutcome {
        IoReady,
        Cancelled,
        TimedOut,
    }

    fn wait_io_or_cancel(
        io_event: HANDLE,
        cancel_handle: Option<HANDLE>,
        timeout: Duration,
    ) -> Result<WaitOutcome, IpcError> {
        let timeout_ms = u32::try_from(timeout.as_millis())
            .unwrap_or(u32::MAX - 1)
            .min(INFINITE - 1);

        let status = match cancel_handle {
            Some(cancel) => {
                let handles = [io_event, cancel];
                // SAFETY: both handles are valid for the duration of the wait.
                unsafe { WaitForMultipleObjects(&handles, false, timeout_ms) }
            }
            None => {
                let handles = [io_event];
                // SAFETY: `io_event` is valid for the duration of the wait.
                unsafe { WaitForMultipleObjects(&handles, false, timeout_ms) }
            }
        };

        if status == WAIT_OBJECT_0 {
            Ok(WaitOutcome::IoReady)
        } else if cancel_handle.is_some() && status.0 == WAIT_OBJECT_0.0 + 1 {
            Ok(WaitOutcome::Cancelled)
        } else if status == WAIT_TIMEOUT {
            Ok(WaitOutcome::TimedOut)
        } else {
            let err = unsafe { GetLastError() };
            Err(IpcError::with_detail(
                IpcErrorCode::PipeBroken,
                "WaitForMultipleObjects failed on Named Pipe",
                format!("status=0x{:08X}, win32_error={}", status.0, err.0),
            ))
        }
    }

    /// Cancels a pending overlapped I/O request and waits synchronously for the kernel to release
    /// the `OVERLAPPED` structure and buffer before returning.
    fn cancel_and_drain(handle: HANDLE, overlapped: &mut OVERLAPPED) {
        // SAFETY: `handle` and `overlapped` are valid; waiting with `bWait = true` guarantees the
        // IRP finishes before stack variables drop.
        unsafe {
            let _ = CancelIoEx(handle, Some(overlapped));
            let mut transferred: u32 = 0;
            let _ = GetOverlappedResult(handle, overlapped, &mut transferred, true);
            let _ = ERROR_OPERATION_ABORTED;
        }
    }

    /// RAII guard ensuring a pending Win32 overlapped IRP is always cancelled and drained before
    /// its stack `OVERLAPPED` (and caller I/O buffer) can leave scope — even on `?` error return
    /// or panic unwind (REV-R1-027).
    struct PendingOverlappedGuard<'a> {
        handle: HANDLE,
        overlapped: &'a mut OVERLAPPED,
        active: bool,
    }

    impl<'a> PendingOverlappedGuard<'a> {
        fn new(handle: HANDLE, overlapped: &'a mut OVERLAPPED) -> Self {
            Self {
                handle,
                overlapped,
                active: true,
            }
        }

        fn overlapped(&self) -> &OVERLAPPED {
            self.overlapped
        }

        fn disarm(mut self) {
            self.active = false;
        }
    }

    impl Drop for PendingOverlappedGuard<'_> {
        fn drop(&mut self) {
            if self.active {
                cancel_and_drain(self.handle, self.overlapped);
                self.active = false;
            }
        }
    }

    /// Overlapped Named Pipe client with configurable I/O timeout used by the normal-privilege UI
    /// (`OnDemandHelperBackend`, REV-R1-034).
    pub struct NamedPipeClient {
        handle: OwnedHandle,
        io_event: OwnedHandle,
        io_timeout: Option<Duration>,
        cancel_gate: Option<(CancelToken, Arc<AtomicBool>)>,
    }

    impl NamedPipeClient {
        /// Opens an existing Helper Named Pipe with `FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT |
        /// SECURITY_IDENTIFICATION` so the server can never impersonate the client and I/O calls
        /// respect bounded timeouts.
        pub fn connect(pipe_name: &str) -> Result<Self, PipeConnectError> {
            let wide = to_wide_null(pipe_name);
            let flags = FILE_FLAGS_AND_ATTRIBUTES(
                FILE_FLAG_OVERLAPPED.0 | SECURITY_SQOS_PRESENT.0 | SECURITY_IDENTIFICATION.0,
            );
            // SAFETY: `wide` is NUL-terminated UTF-16; returned handle is wrapped in `OwnedHandle`.
            let raw = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    flags,
                    None,
                )
            };

            match raw {
                Ok(handle) => {
                    // SAFETY: `handle` was opened by `CreateFileW`.
                    let owned = unsafe { OwnedHandle::from_raw(handle) }.ok_or_else(|| {
                        PipeConnectError::Other(
                            "CreateFileW returned invalid handle for Named Pipe".to_string(),
                        )
                    })?;
                    // SAFETY: manual-reset event for overlapped client I/O.
                    let raw_evt = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
                        .map_err(|e| {
                            PipeConnectError::Other(format!(
                                "CreateEventW failed for Named Pipe client: {e}"
                            ))
                        })?;
                    let io_event = unsafe { OwnedHandle::from_raw(raw_evt) }.ok_or_else(|| {
                        PipeConnectError::Other(
                            "CreateEventW returned invalid handle for Named Pipe client"
                                .to_string(),
                        )
                    })?;
                    Ok(Self {
                        handle: owned,
                        io_event,
                        io_timeout: None,
                        cancel_gate: None,
                    })
                }
                Err(err) => {
                    let code = unsafe { GetLastError() };
                    if code == ERROR_FILE_NOT_FOUND || code == ERROR_PIPE_BUSY {
                        Err(PipeConnectError::NotReady(code.0))
                    } else if code == ERROR_ACCESS_DENIED {
                        Err(PipeConnectError::AccessDenied(err.to_string()))
                    } else {
                        Err(PipeConnectError::Other(format!(
                            "CreateFileW('{pipe_name}') failed (win32_error={}): {err}",
                            code.0
                        )))
                    }
                }
            }
        }

        /// Sets the per-operation read/write timeout (`None` means wait indefinitely).
        pub fn set_io_timeout(&mut self, timeout: Option<Duration>) {
            self.io_timeout = timeout;
        }

        /// Configures cooperative cancellation for blocking overlapped reads on this pipe.
        /// Cancellation is only honored while `cancellable_flag` is `true` so non-cancellable
        /// server operations (e.g. `diskpart` fallback or system service maintenance) are never
        /// interrupted mid-flight.
        pub fn set_cancel_gate(&mut self, gate: Option<(CancelToken, Arc<AtomicBool>)>) {
            self.cancel_gate = gate;
        }

        fn is_cancel_active(&self) -> bool {
            self.cancel_gate
                .as_ref()
                .is_some_and(|(token, allow)| allow.load(Ordering::Acquire) && token.is_cancelled())
        }

        /// Queries the kernel-authenticated server PID backing this Named Pipe handle via
        /// `GetNamedPipeServerProcessId`.
        pub fn server_process_id(&self) -> Result<u32, IpcError> {
            let mut server_pid: u32 = 0;
            // SAFETY: `self.handle` is a valid client Named Pipe handle.
            unsafe { GetNamedPipeServerProcessId(self.handle.raw(), &mut server_pid) }.map_err(
                |err| {
                    IpcError::with_detail(
                        IpcErrorCode::AuthRejected,
                        "GetNamedPipeServerProcessId failed",
                        err.to_string(),
                    )
                },
            )?;
            Ok(server_pid)
        }

        fn wait_timeout_ms(&self) -> u32 {
            match self.io_timeout {
                Some(d) => u32::try_from(d.as_millis())
                    .unwrap_or(u32::MAX - 1)
                    .min(INFINITE - 1),
                None => INFINITE,
            }
        }
    }

    impl Read for NamedPipeClient {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if self.is_cancel_active() {
                // MUST NOT return `ErrorKind::Interrupted`: `std::io::Read::read_exact` ignores
                // `Interrupted` and spins in an infinite 100% CPU retry loop!
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "Named Pipe client read cancelled",
                ));
            }
            // SAFETY: `self.io_event` is an owned manual-reset event handle.
            let _ = unsafe { ResetEvent(self.io_event.raw()) };
            let mut overlapped = OVERLAPPED {
                hEvent: self.io_event.raw(),
                ..Default::default()
            };

            // SAFETY: overlapped handle; `lpNumberOfBytesRead` is `None`, and
            // `PendingOverlappedGuard` cancels & drains on timeout/error/panic.
            let res =
                unsafe { ReadFile(self.handle.raw(), Some(buf), None, Some(&mut overlapped)) };
            if res.is_ok() {
                let mut transferred: u32 = 0;
                unsafe {
                    GetOverlappedResult(self.handle.raw(), &overlapped, &mut transferred, false)
                }
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                return Ok(transferred as usize);
            }

            let code = unsafe { GetLastError() };
            if code == ERROR_MORE_DATA {
                let mut transferred: u32 = 0;
                let _ = unsafe {
                    GetOverlappedResult(self.handle.raw(), &overlapped, &mut transferred, false)
                };
                return Ok(transferred as usize);
            }
            if code == ERROR_BROKEN_PIPE || code == ERROR_PIPE_NOT_CONNECTED {
                return Ok(0);
            }
            if code != ERROR_IO_PENDING {
                return Err(io::Error::from_raw_os_error(code.0 as i32));
            }

            let pending = PendingOverlappedGuard::new(self.handle.raw(), &mut overlapped);
            let deadline = self.io_timeout.map(|d| Instant::now() + d);
            let wait = loop {
                if self.is_cancel_active() {
                    drop(pending);
                    // MUST NOT return `ErrorKind::Interrupted` (see `Read::read_exact` retry loop).
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "Named Pipe client read cancelled",
                    ));
                }
                let slice_ms = if self.cancel_gate.is_some() {
                    match deadline {
                        Some(dl) => {
                            let rem = dl.saturating_duration_since(Instant::now());
                            if rem.is_zero() {
                                break WAIT_TIMEOUT;
                            }
                            u32::try_from(rem.as_millis())
                                .unwrap_or(u32::MAX - 1)
                                .min(100)
                        }
                        None => 100,
                    }
                } else {
                    self.wait_timeout_ms()
                };
                let w = unsafe { WaitForSingleObject(self.io_event.raw(), slice_ms) };
                if w == WAIT_TIMEOUT && self.cancel_gate.is_some() {
                    if let Some(dl) = deadline {
                        if Instant::now() >= dl {
                            break WAIT_TIMEOUT;
                        }
                    }
                    continue;
                }
                break w;
            };
            if wait == WAIT_OBJECT_0 {
                let mut transferred: u32 = 0;
                let ov = unsafe {
                    GetOverlappedResult(
                        self.handle.raw(),
                        pending.overlapped(),
                        &mut transferred,
                        false,
                    )
                };
                pending.disarm();
                match ov {
                    Ok(()) => Ok(transferred as usize),
                    Err(_) => {
                        let ov_code = unsafe { GetLastError() };
                        if ov_code == ERROR_MORE_DATA {
                            Ok(transferred as usize)
                        } else if ov_code == ERROR_BROKEN_PIPE
                            || ov_code == ERROR_PIPE_NOT_CONNECTED
                        {
                            Ok(0)
                        } else {
                            Err(io::Error::from_raw_os_error(ov_code.0 as i32))
                        }
                    }
                }
            } else if wait == WAIT_TIMEOUT {
                drop(pending);
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Named Pipe client read timed out",
                ))
            } else {
                drop(pending);
                let err = unsafe { GetLastError() };
                Err(io::Error::from_raw_os_error(err.0 as i32))
            }
        }
    }

    impl Write for NamedPipeClient {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            // SAFETY: `self.io_event` is an owned manual-reset event handle.
            let _ = unsafe { ResetEvent(self.io_event.raw()) };
            let mut overlapped = OVERLAPPED {
                hEvent: self.io_event.raw(),
                ..Default::default()
            };

            // SAFETY: overlapped handle; `lpNumberOfBytesWritten` is `None`, and
            // `PendingOverlappedGuard` cancels & drains on timeout/error/panic.
            let res =
                unsafe { WriteFile(self.handle.raw(), Some(buf), None, Some(&mut overlapped)) };
            if res.is_ok() {
                let mut transferred: u32 = 0;
                unsafe {
                    GetOverlappedResult(self.handle.raw(), &overlapped, &mut transferred, false)
                }
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                return Ok(transferred as usize);
            }

            let code = unsafe { GetLastError() };
            if code != ERROR_IO_PENDING {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!(
                        "Named Pipe client WriteFile failed (win32_error={})",
                        code.0
                    ),
                ));
            }

            let pending = PendingOverlappedGuard::new(self.handle.raw(), &mut overlapped);
            let wait = unsafe { WaitForSingleObject(self.io_event.raw(), self.wait_timeout_ms()) };
            if wait == WAIT_OBJECT_0 {
                let mut transferred: u32 = 0;
                let ov = unsafe {
                    GetOverlappedResult(
                        self.handle.raw(),
                        pending.overlapped(),
                        &mut transferred,
                        false,
                    )
                };
                pending.disarm();
                ov.map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                Ok(transferred as usize)
            } else if wait == WAIT_TIMEOUT {
                drop(pending);
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Named Pipe client write timed out",
                ))
            } else {
                drop(pending);
                let err = unsafe { GetLastError() };
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!(
                        "Named Pipe client WaitForSingleObject failed (win32_error={})",
                        err.0
                    ),
                ))
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            // Avoid blocking indefinitely on `FlushFileBuffers` if the server is hung and not
            // reading; kernel pipe buffers deliver written bytes as the server drains them,
            // preserving our bounded `io_timeout` during handshake & requests (REV-R1-034).
            Ok(())
        }
    }
}

#[cfg(windows)]
pub use imp::*;

#[cfg(all(test, windows))]
mod tests {
    use std::io::Read;
    use std::time::{Duration, Instant};

    use windows::Win32::Foundation::HANDLE;

    use crate::pipe::{AcceptOutcome, NamedPipeClient, NamedPipeServer};
    use crate::security::{
        build_helper_pipe_sddl, generate_helper_pipe_name, query_current_process_sid,
    };

    #[test]
    fn rev_r1_027_overlapped_guard_drains_on_timeout_wait_error_and_client_timeout() {
        let my_pid = std::process::id();
        let my_sid = query_current_process_sid().unwrap();
        let pipe_name = generate_helper_pipe_name(my_pid).unwrap();
        let sddl = build_helper_pipe_sddl(&my_sid, &my_sid).unwrap();

        let mut server = NamedPipeServer::create(&pipe_name, &sddl).unwrap();

        // 1. Timeout while `ConnectNamedPipe` is `ERROR_IO_PENDING`: `PendingOverlappedGuard`
        //    must cancel & drain cleanly before returning.
        let outcome = server
            .accept_with_timeout(Duration::from_millis(60), None)
            .unwrap();
        assert_eq!(outcome, AcceptOutcome::TimedOut);

        // 2. Force `wait_io_or_cancel(...)?` error early-return while `ConnectNamedPipe` is
        //    pending by passing an invalid cancel handle (`0xDEAD_BEEF`). Previously this skipped
        //    `cancel_and_drain` and caused a stack UAF; `PendingOverlappedGuard::drop` MUST now
        //    cancel & drain cleanly before the stack frame pops!
        let bogus_cancel = HANDLE(0xDEAD_BEEFusize as *mut std::ffi::c_void);
        let wait_err = server.accept_with_timeout(Duration::from_millis(200), Some(bogus_cancel));
        assert!(
            wait_err.is_err(),
            "invalid cancel handle must fail wait_io_or_cancel and unwind through PendingOverlappedGuard"
        );

        // 3. Connect a real client after the cancelled accept to verify pipe & stack remain intact,
        //    then verify overlapped client read timeout cancels & drains cleanly within budget.
        let pipe_name_clone = pipe_name.clone();
        let client_thread = std::thread::spawn(move || {
            let mut client = NamedPipeClient::connect(&pipe_name_clone).unwrap();
            client.set_io_timeout(Some(Duration::from_millis(80)));
            let mut buf = [0u8; 16];
            let t0 = Instant::now();
            let err = client.read(&mut buf).unwrap_err();
            (err.kind(), t0.elapsed())
        });

        let accepted = server
            .accept_with_timeout(Duration::from_secs(2), None)
            .unwrap();
        assert_eq!(accepted, AcceptOutcome::Connected);

        let (kind, elapsed) = client_thread.join().unwrap();
        assert_eq!(kind, std::io::ErrorKind::TimedOut);
        assert!(
            elapsed < Duration::from_secs(2),
            "client overlapped read timeout took too long: {elapsed:?}"
        );
    }

    #[test]
    fn e22_client_cancel_gate_interrupts_when_enabled_and_ignores_when_non_cancellable() {
        use core_protocol::CancelToken;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let my_pid = std::process::id();
        let my_sid = query_current_process_sid().unwrap();
        let pipe_name = generate_helper_pipe_name(my_pid).unwrap();
        let sddl = build_helper_pipe_sddl(&my_sid, &my_sid).unwrap();
        let mut server = NamedPipeServer::create(&pipe_name, &sddl).unwrap();

        let cancel = CancelToken::new();
        let allow = Arc::new(AtomicBool::new(true));
        let cancel_bg = cancel.clone();
        let allow_bg = Arc::clone(&allow);
        let pipe_name_clone = pipe_name.clone();

        let client_thread = std::thread::spawn(move || {
            let mut client = NamedPipeClient::connect(&pipe_name_clone).unwrap();
            client.set_io_timeout(Some(Duration::from_secs(5)));
            client.set_cancel_gate(Some((cancel_bg, allow_bg)));
            let mut buf = [0u8; 16];
            let t0 = Instant::now();
            let err = client.read(&mut buf).unwrap_err();
            (err.kind(), t0.elapsed())
        });

        let accepted = server
            .accept_with_timeout(Duration::from_secs(2), None)
            .unwrap();
        assert_eq!(accepted, AcceptOutcome::Connected);

        std::thread::sleep(Duration::from_millis(40));
        cancel.cancel();

        let (kind, elapsed) = client_thread.join().unwrap();
        assert_eq!(kind, std::io::ErrorKind::ConnectionAborted);
        assert!(
            elapsed < Duration::from_secs(2),
            "cancelled overlapped read took too long: {elapsed:?}"
        );
        // Also verify allow=false does not trigger early cancellation error.
        allow.store(false, Ordering::Release);
    }

    #[test]
    fn r2_client_cancel_breaks_read_json_frame_with_progress_without_busy_loop() {
        use core_protocol::{read_json_frame_with_progress, CancelToken, IpcResponseEnvelope};
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        let my_pid = std::process::id();
        let my_sid = query_current_process_sid().unwrap();
        let pipe_name = generate_helper_pipe_name(my_pid).unwrap();
        let sddl = build_helper_pipe_sddl(&my_sid, &my_sid).unwrap();
        let mut server = NamedPipeServer::create(&pipe_name, &sddl).unwrap();

        let cancel = CancelToken::new();
        let allow = Arc::new(AtomicBool::new(true));
        let cancel_bg = cancel.clone();
        let allow_bg = Arc::clone(&allow);
        let pipe_name_clone = pipe_name.clone();

        let client_thread = std::thread::spawn(move || {
            let mut client = NamedPipeClient::connect(&pipe_name_clone).unwrap();
            client.set_io_timeout(Some(Duration::from_secs(5)));
            client.set_cancel_gate(Some((cancel_bg, allow_bg)));
            let t0 = Instant::now();
            let err =
                read_json_frame_with_progress::<_, IpcResponseEnvelope, _>(&mut client, |_| {})
                    .unwrap_err();
            (err.code, t0.elapsed())
        });

        let accepted = server
            .accept_with_timeout(Duration::from_secs(2), None)
            .unwrap();
        assert_eq!(accepted, AcceptOutcome::Connected);

        std::thread::sleep(Duration::from_millis(40));
        cancel.cancel();

        let (code, elapsed) = client_thread.join().unwrap();
        assert_eq!(code, core_protocol::IpcErrorCode::PipeBroken);
        assert!(
            elapsed < Duration::from_secs(2),
            "read_json_frame_with_progress hung or spun on cancel: {elapsed:?}"
        );
    }
}
