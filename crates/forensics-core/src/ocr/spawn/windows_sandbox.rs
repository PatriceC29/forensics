//! The helper on Windows, created inside its sandbox: a process cannot put
//! itself in one, so the application does it for the child.
//!
//! * It runs in an **AppContainer** with no capability (`forensics.ocr`): no
//!   network (the firewall's filters -- the only way Windows denies a process
//!   the network; the socket driver itself checks nothing), and no file but
//!   those every AppContainer may read (the system's, Program Files) and the
//!   ones granted to it: the helper and the engine's folders (`grant_read`;
//!   installed under Program Files they already are). The user's files and
//!   the evidence are not.
//! * A **job object** allows no second process, no UI, caps memory, and kills
//!   the helper when the application goes away.
//! * Only the three pipe ends it needs are inherited (a handle list).
//!
//! A restricted token (the null SID, Chromium's renderers) was tried first and
//! dropped: its first thread must impersonate a milder token to load anything,
//! but Windows' loader maps libraries on worker threads of its own, which do
//! not impersonate -- loads failed at random (`STATUS_DLL_NOT_FOUND`).

use std::ffi::c_void;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::io::FromRawHandle;
use std::sync::{Arc, Mutex};

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, LocalFree, SetHandleInformation, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS,
    GENERIC_EXECUTE, GENERIC_READ, HANDLE, HANDLE_FLAGS, HANDLE_FLAG_INHERIT, HLOCAL,
    WAIT_OBJECT_0,
};
use windows::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W,
    GRANT_ACCESS, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows::Win32::Security::{
    EqualSid, FreeSid, GetAce, ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, SetInformationJobObject, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_UILIMIT,
};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, ResumeThread, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject, CREATE_SUSPENDED, DETACHED_PROCESS, EXTENDED_STARTUPINFO_PRESENT,
    INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

use super::Launch;
use crate::ocr::Terminate;

/// The AppContainer the helper runs in.
const APP_CONTAINER: &str = "forensics.ocr";
/// Memory the helper and its engine may use at most, all together.
const JOB_MEMORY: usize = 4 * 1024 * 1024 * 1024;
/// Every UI restriction of a job (`JOB_OBJECT_UILIMIT_ALL`).
const UI_LIMIT_ALL: JOB_OBJECT_UILIMIT = JOB_OBJECT_UILIMIT(0x0000_00FF);
/// `ACCESS_ALLOWED_ACE_TYPE`.
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

/// A handle closed on drop.
struct Handle(HANDLE);

// SAFETY: a handle is a process-wide number; it may be used from any thread.
unsafe impl Send for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: the handle is ours and closed once.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

/// A SID the system allocated, freed on drop.
struct Sid(PSID);

impl Drop for Sid {
    fn drop(&mut self) {
        // SAFETY: allocated by `CreateAppContainerProfile` or
        // `DeriveAppContainerSidFromAppContainerName`.
        unsafe { FreeSid(self.0) };
    }
}

/// The helper process and the job holding it.
struct Process {
    process: Handle,
    _job: Handle,
}

impl Terminate for Process {
    fn kill(&mut self) {
        // SAFETY: a valid process handle.
        let _ = unsafe { TerminateProcess(self.process.0, 1) };
    }
    fn has_ended(&mut self) -> bool {
        // SAFETY: a valid process handle.
        unsafe { WaitForSingleObject(self.process.0, 0) == WAIT_OBJECT_0 }
    }
    fn wait(&mut self) {
        // SAFETY: a valid process handle.
        unsafe { WaitForSingleObject(self.process.0, INFINITE) };
    }
    fn exit_code(&mut self) -> Option<i64> {
        let mut code = 0u32;
        // SAFETY: a valid process handle; `code` is written by the call.
        unsafe { GetExitCodeProcess(self.process.0, &mut code) }.ok()?;
        Some(i64::from(code))
    }
}

/// Names the step that failed (an access-denied alone says nothing).
fn at<T>(step: &str, r: windows::core::Result<T>) -> windows::core::Result<T> {
    r.map_err(|e| windows::core::Error::new(e.code(), format!("{step}: {}", e.message())))
}

fn err(e: windows::core::Error) -> io::Error {
    io::Error::other(e.to_string())
}

fn quote(s: &std::ffi::OsStr) -> String {
    format!("\"{}\"", s.to_string_lossy().replace('"', "\\\""))
}

/// The helper's output, its input, and what ends it.
type Spawned = (
    Box<dyn Read + Send>,
    Box<dyn Write + Send>,
    Arc<Mutex<dyn Terminate>>,
);

pub(super) fn spawn(launch: &Launch) -> io::Result<Spawned> {
    // SAFETY: the Win32 calls below follow their documented contracts; every
    // handle opened here is wrapped in `Handle` so it is closed on every path.
    unsafe { spawn_inner(launch) }.map_err(err)
}

unsafe fn spawn_inner(launch: &Launch) -> windows::core::Result<Spawned> {
    let container = Sid(at("AppContainer", app_container())?);
    // What the helper is loaded from, readable from the AppContainer -- its
    // own file too, which the loader reads again from inside (a new build
    // does not inherit its folder's entry).
    grant_read(&launch.helper, container.0, false);
    if let Some(dir) = launch.helper.parent() {
        grant_read(dir, container.0, false);
    }
    for dir in &launch.readable {
        grant_read(dir, container.0, true);
    }

    // --- the pipes: the child's ends inherited, ours not ---
    let inherit = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: true.into(),
    };
    let (mut in_read, mut in_write) = (HANDLE::default(), HANDLE::default());
    CreatePipe(&mut in_read, &mut in_write, Some(&inherit), 0)?;
    let (in_read, in_write) = (Handle(in_read), Handle(in_write));
    let (mut out_read, mut out_write) = (HANDLE::default(), HANDLE::default());
    CreatePipe(&mut out_read, &mut out_write, Some(&inherit), 0)?;
    let (out_read, out_write) = (Handle(out_read), Handle(out_write));
    SetHandleInformation(in_write.0, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0))?;
    SetHandleInformation(out_read.0, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0))?;
    // The helper's standard error goes nowhere -- unless a developer asks, with
    // `FORENSICS_HELPER_STDERR=<file>`, to find why a helper does not start (the
    // handle is opened here, so the sandboxed process needs no right on the file).
    let diagnostic = std::env::var_os("FORENSICS_HELPER_STDERR");
    let nul = Handle(match &diagnostic {
        Some(file) => CreateFileW(
            PCWSTR(wide(&file.to_string_lossy()).as_ptr()),
            FILE_GENERIC_WRITE.0,
            FILE_SHARE_READ,
            Some(&inherit),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )?,
        None => CreateFileW(
            PCWSTR(wide("NUL").as_ptr()),
            FILE_GENERIC_WRITE.0,
            FILE_SHARE_WRITE,
            Some(&inherit),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )?,
    });

    // --- the process, created suspended, in the AppContainer ---
    let inheritable = [in_read.0, out_write.0, nul.0];
    let capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: container.0,
        ..Default::default()
    };
    let mut attr_size = 0usize;
    let _ = InitializeProcThreadAttributeList(None, 2, Some(0), &mut attr_size);
    let mut attr_buf = vec![0u8; attr_size];
    let attributes = LPPROC_THREAD_ATTRIBUTE_LIST(attr_buf.as_mut_ptr().cast());
    InitializeProcThreadAttributeList(Some(attributes), 2, Some(0), &mut attr_size)?;
    let set = UpdateProcThreadAttribute(
        attributes,
        0,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
        Some(inheritable.as_ptr().cast()),
        std::mem::size_of_val(&inheritable),
        None,
        None,
    )
    .and_then(|()| {
        UpdateProcThreadAttribute(
            attributes,
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
            Some(std::ptr::from_ref(&capabilities).cast()),
            std::mem::size_of_val(&capabilities),
            None,
            None,
        )
    });
    if let Err(e) = set {
        DeleteProcThreadAttributeList(attributes);
        return Err(e);
    }
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = in_read.0;
    startup.StartupInfo.hStdOutput = out_write.0;
    startup.StartupInfo.hStdError = nul.0;
    startup.lpAttributeList = attributes;

    let mut command = wide(&format!(
        "{} {}",
        quote(launch.helper.as_os_str()),
        launch
            .args
            .iter()
            .map(|a| quote(a))
            .collect::<Vec<_>>()
            .join(" ")
    ));
    let mut info = PROCESS_INFORMATION::default();
    let created = CreateProcessW(
        PCWSTR(wide(&launch.helper.to_string_lossy()).as_ptr()),
        Some(PWSTR(command.as_mut_ptr())),
        None,
        None,
        true,
        // No console: one would be a second process (`conhost.exe`), which
        // the job forbids.
        EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | DETACHED_PROCESS,
        None,
        PCWSTR::null(),
        &startup.StartupInfo,
        &mut info,
    );
    DeleteProcThreadAttributeList(attributes);
    at("CreateProcess", created)?;
    let (process, thread) = (Handle(info.hProcess), Handle(info.hThread));

    // --- the job: one process, no UI, bounded memory, ends with us ---
    let job = Handle(CreateJobObjectW(None, PCWSTR::null())?);
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_JOB_MEMORY;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    limits.JobMemoryLimit = JOB_MEMORY;
    let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: UI_LIMIT_ALL,
    };
    let joined = SetInformationJobObject(
        job.0,
        JobObjectExtendedLimitInformation,
        std::ptr::from_ref(&limits).cast(),
        std::mem::size_of_val(&limits) as u32,
    )
    .and_then(|()| {
        SetInformationJobObject(
            job.0,
            JobObjectBasicUIRestrictions,
            std::ptr::from_ref(&ui).cast(),
            std::mem::size_of_val(&ui) as u32,
        )
    })
    .and_then(|()| AssignProcessToJobObject(job.0, process.0));
    if let Err(e) = joined {
        let _ = TerminateProcess(process.0, 1);
        return at("job", Err(e));
    }
    ResumeThread(thread.0);

    // Our ends of the pipes as files.
    let to_child = File::from_raw_handle(in_write.0 .0);
    std::mem::forget(in_write);
    let from_child = File::from_raw_handle(out_read.0 .0);
    std::mem::forget(out_read);
    Ok((
        Box::new(from_child),
        Box::new(to_child),
        Arc::new(Mutex::new(Process { process, _job: job })),
    ))
}

/// The AppContainer's SID, its profile registered the first time (a process
/// cannot be created in an AppContainer that has none).
unsafe fn app_container() -> windows::core::Result<PSID> {
    // One creation at a time: the viewer's picture helper and the player's helpers
    // start together, and two `CreateAppContainerProfile` for the same name racing
    // each other fail with "access denied" (0x80070005) -- seen on a .MOV of a phone
    // backup, which starts both.
    static CREATING: Mutex<()> = Mutex::new(());
    let _one_at_a_time = CREATING.lock().unwrap_or_else(|e| e.into_inner());
    let name = wide(APP_CONTAINER);
    match CreateAppContainerProfile(
        PCWSTR(name.as_ptr()),
        PCWSTR(wide("Forensics OCR").as_ptr()),
        PCWSTR(wide("Reads the text of pictures, without files or network").as_ptr()),
        None,
    ) {
        // The profile is there already (made by an earlier start, or by another
        // process at the same moment): its identity is derived from its name.
        Err(e)
            if e.code() == ERROR_ALREADY_EXISTS.to_hresult()
                || e.code() == ERROR_ACCESS_DENIED.to_hresult() =>
        {
            DeriveAppContainerSidFromAppContainerName(PCWSTR(name.as_ptr()))
        }
        other => other,
    }
}

/// Gives the AppContainer read access to `path` (and, with `inherit`, to
/// what it holds). A folder whose access list cannot be changed (Program
/// Files, not ours) already grants it to every AppContainer; any other
/// failure is left to the helper's start, which then says the engine did not
/// load.
unsafe fn grant_read(path: &std::path::Path, container: PSID, inherit: bool) {
    let name = wide(&path.to_string_lossy());
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    if GetNamedSecurityInfoW(
        PCWSTR(name.as_ptr()),
        SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION,
        None,
        None,
        Some(&mut dacl),
        None,
        &mut descriptor,
    )
    .is_err()
    {
        return;
    }
    // Already granted: nothing to write (writing again would walk the whole
    // folder to propagate inheritance).
    if !dacl.is_null() {
        for i in 0..u32::from((*dacl).AceCount) {
            let mut ace: *mut c_void = std::ptr::null_mut();
            if GetAce(dacl, i, &mut ace).is_ok() {
                let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
                if (*ace).Header.AceType == ACCESS_ALLOWED_ACE_TYPE
                    && EqualSid(
                        PSID(std::ptr::addr_of_mut!((*ace).SidStart).cast()),
                        container,
                    )
                    .is_ok()
                {
                    LocalFree(Some(HLOCAL(descriptor.0)));
                    return;
                }
            }
        }
    }
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: GENERIC_READ.0 | GENERIC_EXECUTE.0,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: if inherit {
            SUB_CONTAINERS_AND_OBJECTS_INHERIT
        } else {
            NO_INHERITANCE
        },
        Trustee: TRUSTEE_W {
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: PWSTR(container.0.cast()),
            ..Default::default()
        },
    };
    let mut merged: *mut ACL = std::ptr::null_mut();
    if SetEntriesInAclW(Some(&[entry]), Some(dacl), &mut merged).is_ok() {
        let _ = SetNamedSecurityInfoW(
            PCWSTR(name.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(merged),
            None,
        );
        LocalFree(Some(HLOCAL(merged.cast())));
    }
    LocalFree(Some(HLOCAL(descriptor.0)));
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
