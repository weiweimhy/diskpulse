//! Multi-instance hardened Named Pipe server (`\\.\pipe\DiskPulse.Service.v1`) and client
//! for `DiskPulseService` (Spec 07 §2.2).
//!
//! Key security invariants:
//! - Instance `#0` MUST be created with `FILE_FLAG_FIRST_PIPE_INSTANCE` (aborts immediately on
//!   `ERROR_ACCESS_DENIED` if another process already squatted the pipe name).
//! - Instances `#1..#(N-1)` are created only after `#0` succeeds and OMIT `FILE_FLAG_FIRST_PIPE_INSTANCE`.
//! - All instances enforce `PIPE_REJECT_REMOTE_CLIENTS` and SDDL DACL + Medium MIC (`S:(ML;;NW;;;ME)`).
//! - Overlapped I/O uses `PendingOverlappedGuard` (`CancelIoEx` + `GetOverlappedResult(..., true)`)
//!   and wakes promptly on `stop_event` (`SERVICE_CONTROL_STOP`).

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
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeServerProcessId,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows::Win32::System::Threading::{
        CreateEventW, ResetEvent, WaitForMultipleObjects, WaitForSingleObject, INFINITE,
    };
    use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

    use crate::security::{to_wide_null, OwnedHandle};

    const PIPE_BUFFER_SIZE_BYTES: u32 = 256 * 1024;
    const IN_FLIGHT_FRAME_TIMEOUT: Duration = Duration::from_secs(30);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum AcceptOutcome {
        Connected,
        StopRequested,
    }

    #[derive(Debug)]
    pub enum NextRequestOutcome {
        Request(Box<IpcRequestEnvelope>),
        StopRequested,
        PeerDisconnected,
    }

    #[derive(Debug)]
    pub enum PipeConnectError {
        NotReady(u32),
        AccessDenied(String),
        Other(String),
    }

    /// Single Named Pipe server instance owned by one worker thread inside `DiskPulseService`.
    pub struct ServicePipeInstance {
        handle: OwnedHandle,
        io_event: OwnedHandle,
    }

    impl ServicePipeInstance {
        /// Creates instance `#0` (`is_first == true`, enforcing `FILE_FLAG_FIRST_PIPE_INSTANCE`)
        /// or additional instances (`is_first == false`).
        pub fn create(
            pipe_name: &str,
            sddl: &str,
            max_instances: u32,
            is_first: bool,
        ) -> Result<Self, IpcError> {
            let wide_name = to_wide_null(pipe_name);
            let wide_sddl = to_wide_null(sddl);

            let mut raw_sd = PSECURITY_DESCRIPTOR::default();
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

            let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
            if is_first {
                open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
            }
            let pipe_mode =
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

            let raw_pipe = unsafe {
                CreateNamedPipeW(
                    PCWSTR(wide_name.as_ptr()),
                    open_mode,
                    pipe_mode,
                    max_instances.clamp(1, 255),
                    PIPE_BUFFER_SIZE_BYTES,
                    PIPE_BUFFER_SIZE_BYTES,
                    0,
                    Some(&sa),
                )
            };
            let create_err = if raw_pipe == INVALID_HANDLE_VALUE {
                Some((unsafe { GetLastError() }, io::Error::last_os_error()))
            } else {
                None
            };

            if !raw_sd.0.is_null() {
                let _ = unsafe { LocalFree(Some(HLOCAL(raw_sd.0))) };
            }

            if let Some((win_err, os_err)) = create_err {
                if win_err == ERROR_ACCESS_DENIED && is_first {
                    return Err(IpcError::with_detail(
                        IpcErrorCode::AuthRejected,
                        format!(
                            "Named Pipe '{pipe_name}' is already claimed (possible pipe squatting); aborting startup"
                        ),
                        os_err.to_string(),
                    ));
                }
                return Err(IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    format!("CreateNamedPipeW failed for '{pipe_name}'"),
                    os_err.to_string(),
                ));
            }

            let handle = unsafe { OwnedHandle::from_raw(raw_pipe) }.ok_or_else(|| {
                IpcError::new(
                    IpcErrorCode::InternalError,
                    "CreateNamedPipeW returned null handle",
                )
            })?;

            let raw_event =
                unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.map_err(|err| {
                    IpcError::with_detail(
                        IpcErrorCode::InternalError,
                        "CreateEventW failed for ServicePipeInstance",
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

        #[inline]
        pub fn raw_handle(&self) -> HANDLE {
            self.handle.raw()
        }

        /// Waits for a client connection, returning promptly when `stop_event` is signaled.
        pub fn accept_with_stop(&mut self, stop_event: HANDLE) -> Result<AcceptOutcome, IpcError> {
            let _ = unsafe { ResetEvent(self.io_event.raw()) };
            let mut overlapped = OVERLAPPED {
                hEvent: self.io_event.raw(),
                ..Default::default()
            };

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
            match wait_io_or_stop(self.io_event.raw(), Some(stop_event), None)? {
                WaitOutcome::IoReady => {
                    let mut transferred: u32 = 0;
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
                WaitOutcome::StopRequested => {
                    drop(pending);
                    Ok(AcceptOutcome::StopRequested)
                }
                WaitOutcome::TimedOut => {
                    drop(pending);
                    unreachable!("accept_with_stop uses infinite wait")
                }
            }
        }

        /// Immediately drops an unauthenticated/rejected client without reading or writing a byte.
        pub fn disconnect_rejected(&mut self) {
            let _ = unsafe { DisconnectNamedPipe(self.handle.raw()) };
        }

        /// Flushes any remaining outgoing bytes and disconnects the client cleanly.
        pub fn disconnect_clean(&mut self) {
            let _ = unsafe { FlushFileBuffers(self.handle.raw()) };
            let _ = unsafe { DisconnectNamedPipe(self.handle.raw()) };
        }

        /// Waits for the next JSON control frame request envelope, waking immediately when
        /// `stop_event` becomes signaled or the client disconnects.
        pub fn read_next_request_envelope(
            &mut self,
            stop_event: HANDLE,
        ) -> Result<NextRequestOutcome, IpcError> {
            let mut header = [0u8; FRAME_HEADER_BYTES];
            let first = self.read_some_overlapped(&mut header[0..1], None, Some(stop_event))?;
            match first {
                ReadSomeOutcome::Bytes(0) | ReadSomeOutcome::PeerDisconnected => {
                    return Ok(NextRequestOutcome::PeerDisconnected);
                }
                ReadSomeOutcome::StopRequested => return Ok(NextRequestOutcome::StopRequested),
                ReadSomeOutcome::TimedOut => unreachable!("infinite wait on idle pipe"),
                ReadSomeOutcome::Bytes(1) => {}
                ReadSomeOutcome::Bytes(_) => unreachable!("requested 1 byte"),
            }

            let deadline = Instant::now() + IN_FLIGHT_FRAME_TIMEOUT;
            self.read_exact_until(&mut header[1..FRAME_HEADER_BYTES], deadline, stop_event)?;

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
                self.read_exact_until(&mut payload, deadline, stop_event)?;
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

        pub fn writer(
            &mut self,
            write_timeout: Duration,
            stop_event: HANDLE,
        ) -> OverlappedPipeWriter<'_> {
            OverlappedPipeWriter {
                server: self,
                write_timeout,
                stop_event,
            }
        }

        fn read_exact_until(
            &mut self,
            mut buf: &mut [u8],
            deadline: Instant,
            stop_event: HANDLE,
        ) -> Result<(), IpcError> {
            while !buf.is_empty() {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(IpcError::new(
                        IpcErrorCode::PipeBroken,
                        "timed out reading in-flight IPC frame",
                    ));
                }
                match self.read_some_overlapped(buf, Some(remaining), Some(stop_event))? {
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
                    ReadSomeOutcome::StopRequested => {
                        return Err(IpcError::new(
                            IpcErrorCode::PipeBroken,
                            "service stopping mid-frame",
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
            timeout: Option<Duration>,
            stop_event: Option<HANDLE>,
        ) -> Result<ReadSomeOutcome, IpcError> {
            let _ = unsafe { ResetEvent(self.io_event.raw()) };
            let mut overlapped = OVERLAPPED {
                hEvent: self.io_event.raw(),
                ..Default::default()
            };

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
                    "ReadFile on service Named Pipe failed",
                    format!("win32_error={}", err.0),
                ));
            }

            let pending = PendingOverlappedGuard::new(self.handle.raw(), &mut overlapped);
            match wait_io_or_stop(self.io_event.raw(), stop_event, timeout)? {
                WaitOutcome::IoReady => {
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
                WaitOutcome::StopRequested => {
                    drop(pending);
                    Ok(ReadSomeOutcome::StopRequested)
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
            stop_event: HANDLE,
        ) -> io::Result<usize> {
            let _ = unsafe { ResetEvent(self.io_event.raw()) };
            let mut overlapped = OVERLAPPED {
                hEvent: self.io_event.raw(),
                ..Default::default()
            };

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
            let wait = wait_io_or_stop(self.io_event.raw(), Some(stop_event), Some(timeout))
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
            match wait {
                WaitOutcome::IoReady => {
                    let mut transferred: u32 = 0;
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
                WaitOutcome::StopRequested => {
                    drop(pending);
                    Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "service stopped during pipe write",
                    ))
                }
                WaitOutcome::TimedOut => {
                    drop(pending);
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "service pipe write timed out",
                    ))
                }
            }
        }
    }

    pub struct OverlappedPipeWriter<'a> {
        server: &'a mut ServicePipeInstance,
        write_timeout: Duration,
        stop_event: HANDLE,
    }

    impl Write for OverlappedPipeWriter<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            self.server
                .write_some_overlapped(buf, self.write_timeout, self.stop_event)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    enum ReadSomeOutcome {
        Bytes(usize),
        TimedOut,
        StopRequested,
        PeerDisconnected,
    }

    enum WaitOutcome {
        IoReady,
        StopRequested,
        TimedOut,
    }

    fn wait_io_or_stop(
        io_event: HANDLE,
        stop_event: Option<HANDLE>,
        timeout: Option<Duration>,
    ) -> Result<WaitOutcome, IpcError> {
        let timeout_ms = match timeout {
            Some(d) => u32::try_from(d.as_millis())
                .unwrap_or(u32::MAX - 1)
                .min(INFINITE - 1),
            None => INFINITE,
        };

        let status = match stop_event {
            Some(stop) => {
                let handles = [io_event, stop];
                unsafe { WaitForMultipleObjects(&handles, false, timeout_ms) }
            }
            None => {
                let handles = [io_event];
                unsafe { WaitForMultipleObjects(&handles, false, timeout_ms) }
            }
        };

        if status == WAIT_OBJECT_0 {
            Ok(WaitOutcome::IoReady)
        } else if stop_event.is_some() && status.0 == WAIT_OBJECT_0.0 + 1 {
            Ok(WaitOutcome::StopRequested)
        } else if status == WAIT_TIMEOUT {
            Ok(WaitOutcome::TimedOut)
        } else {
            let err = unsafe { GetLastError() };
            Err(IpcError::with_detail(
                IpcErrorCode::PipeBroken,
                "WaitForMultipleObjects failed on service Named Pipe",
                format!("status=0x{:08X}, win32_error={}", status.0, err.0),
            ))
        }
    }

    fn cancel_and_drain(handle: HANDLE, overlapped: &mut OVERLAPPED) {
        unsafe {
            let _ = CancelIoEx(handle, Some(overlapped));
            let mut transferred: u32 = 0;
            let _ = GetOverlappedResult(handle, overlapped, &mut transferred, true);
            let _ = ERROR_OPERATION_ABORTED;
        }
    }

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

    /// Overlapped Named Pipe client used by [`crate::WindowsServiceBackend`].
    pub struct ServicePipeClient {
        handle: OwnedHandle,
        io_event: OwnedHandle,
        io_timeout: Option<Duration>,
        cancel_gate: Option<(CancelToken, Arc<AtomicBool>)>,
    }

    impl ServicePipeClient {
        /// Opens `\\.\pipe\DiskPulse.Service.v1` with `FILE_FLAG_OVERLAPPED |
        /// SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`.
        pub fn connect(pipe_name: &str) -> Result<Self, PipeConnectError> {
            let wide = to_wide_null(pipe_name);
            let flags = FILE_FLAGS_AND_ATTRIBUTES(
                FILE_FLAG_OVERLAPPED.0 | SECURITY_SQOS_PRESENT.0 | SECURITY_IDENTIFICATION.0,
            );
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
                    let owned = unsafe { OwnedHandle::from_raw(handle) }.ok_or_else(|| {
                        PipeConnectError::Other(
                            "CreateFileW returned invalid handle for service pipe".to_string(),
                        )
                    })?;
                    let raw_evt = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
                        .map_err(|e| {
                            PipeConnectError::Other(format!(
                                "CreateEventW failed for service pipe client: {e}"
                            ))
                        })?;
                    let io_event = unsafe { OwnedHandle::from_raw(raw_evt) }.ok_or_else(|| {
                        PipeConnectError::Other(
                            "CreateEventW returned invalid handle for service pipe client"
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

        pub fn set_io_timeout(&mut self, timeout: Option<Duration>) {
            self.io_timeout = timeout;
        }

        pub fn set_cancel_gate(&mut self, gate: Option<(CancelToken, Arc<AtomicBool>)>) {
            self.cancel_gate = gate;
        }

        fn is_cancel_active(&self) -> bool {
            self.cancel_gate
                .as_ref()
                .is_some_and(|(token, allow)| allow.load(Ordering::Acquire) && token.is_cancelled())
        }

        pub fn server_process_id(&self) -> Result<u32, IpcError> {
            let mut server_pid: u32 = 0;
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

    impl Read for ServicePipeClient {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if self.is_cancel_active() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "service pipe client read cancelled",
                ));
            }
            let _ = unsafe { ResetEvent(self.io_event.raw()) };
            let mut overlapped = OVERLAPPED {
                hEvent: self.io_event.raw(),
                ..Default::default()
            };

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
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "service pipe client read cancelled",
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
                    "service pipe client read timed out",
                ))
            } else {
                drop(pending);
                let err = unsafe { GetLastError() };
                Err(io::Error::from_raw_os_error(err.0 as i32))
            }
        }
    }

    impl Write for ServicePipeClient {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let _ = unsafe { ResetEvent(self.io_event.raw()) };
            let mut overlapped = OVERLAPPED {
                hEvent: self.io_event.raw(),
                ..Default::default()
            };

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
                    format!("service pipe WriteFile failed (win32_error={})", code.0),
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
                    "service pipe client write timed out",
                ))
            } else {
                drop(pending);
                let err = unsafe { GetLastError() };
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!(
                        "service pipe WaitForSingleObject failed (win32_error={})",
                        err.0
                    ),
                ))
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}

#[cfg(windows)]
pub use imp::*;
