//! Raw Win32 declarations and thin safe wrappers. No external crates.

#![allow(non_snake_case)]

use std::ffi::c_void;

pub type Handle = isize;

pub const INVALID_HANDLE_VALUE: Handle = -1;

pub const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
pub const PROCESS_VM_READ: u32 = 0x0010;

pub const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
pub const TOKEN_QUERY: u32 = 0x0008;
pub const SE_PRIVILEGE_ENABLED: u32 = 0x0002;
pub const ERROR_NOT_ALL_ASSIGNED: u32 = 1300;

pub const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
pub const TH32CS_SNAPMODULE: u32 = 0x0000_0008;
pub const TH32CS_SNAPMODULE32: u32 = 0x0000_0010;

pub const MEM_COMMIT: u32 = 0x0000_1000;
pub const PAGE_NOACCESS: u32 = 0x01;
pub const PAGE_GUARD: u32 = 0x100;
pub const PAGE_PROTECT_MASK: u32 = 0xFF;

pub const PAGE_SIZE: usize = 0x1000;
const MAX_PATH: usize = 260;
const ERROR_BAD_LENGTH: u32 = 24;
const ERROR_PARTIAL_COPY: u32 = 299;

#[repr(C)]
struct Luid {
    low: u32,
    high: i32,
}

#[repr(C)]
struct TokenPrivileges {
    count: u32,
    luid: Luid,
    attributes: u32,
}

#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; MAX_PATH],
}

impl ProcessEntry32W {
    fn new() -> Self {
        // SAFETY: plain-old-data, all-zero is valid; dw_size is set immediately.
        let mut entry: Self = unsafe { std::mem::zeroed() };
        entry.dw_size = std::mem::size_of::<Self>() as u32;
        entry
    }
}

#[repr(C)]
// MODULEENTRY32W layout: dwSize +0, th32ModuleID +4, th32ProcessID +8,
// GlblcntUsage +12, ProccntUsage +16, modBaseAddr +24 (pointer-aligned),
// modBaseSize +32, hModule +40, szModule +48, szExePath +560.
struct ModuleEntry32W {
    dw_size: u32,
    th32_module_id: u32,
    th32_process_id: u32,
    glblcnt_usage: u32,
    proccnt_usage: u32,
    mod_base_addr: *mut u8,
    mod_base_size: u32,
    h_module: Handle,
    mod_name: [u16; 256],
    sz_exe_path: [u16; MAX_PATH],
}

impl ModuleEntry32W {
    fn new() -> Self {
        // SAFETY: plain-old-data, all-zero is valid; dw_size is set immediately.
        let mut entry: Self = unsafe { std::mem::zeroed() };
        entry.dw_size = std::mem::size_of::<Self>() as u32;
        entry
    }
}

/// `MEMORY_BASIC_INFORMATION`: the `PartitionId` field only exists on 64-bit.
#[repr(C)]
struct MemoryBasicInformation {
    base_address: *mut c_void,
    allocation_base: *mut c_void,
    allocation_protect: u32,
    #[cfg(target_pointer_width = "64")]
    partition_id: u16,
    region_size: usize,
    state: u32,
    protect: u32,
    ty: u32,
}

impl MemoryBasicInformation {
    fn zeroed() -> Self {
        // SAFETY: plain-old-data, the kernel fills every field.
        unsafe { std::mem::zeroed() }
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> u32;
    fn CloseHandle(handle: Handle) -> i32;
    fn GetCurrentProcess() -> Handle;
    fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> Handle;
    fn ReadProcessMemory(
        process: Handle,
        base: *const c_void,
        buffer: *mut c_void,
        size: usize,
        bytes_read: *mut usize,
    ) -> i32;
    fn VirtualQueryEx(
        process: Handle,
        address: *const c_void,
        buffer: *mut MemoryBasicInformation,
        length: usize,
    ) -> usize;
    fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> Handle;
    fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
    fn Module32FirstW(snapshot: Handle, entry: *mut ModuleEntry32W) -> i32;
    fn Module32NextW(snapshot: Handle, entry: *mut ModuleEntry32W) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn LookupPrivilegeValueW(system: *const u16, name: *const u16, luid: *mut Luid) -> i32;
    fn AdjustTokenPrivileges(
        token: Handle,
        disable_all: i32,
        new_state: *const TokenPrivileges,
        buffer_length: u32,
        previous_state: *mut c_void,
        return_length: *mut u32,
    ) -> i32;
}

/// Closes its handle exactly once.
pub struct OwnedHandle(Handle);

impl OwnedHandle {
    fn new(handle: Handle) -> Option<Self> {
        if handle == 0 || handle == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(handle))
        }
    }

    pub fn raw(&self) -> Handle {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: the handle is owned by this value and closed exactly once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub fn last_error() -> u32 {
    // SAFETY: GetLastError takes no arguments and has no preconditions.
    unsafe { GetLastError() }
}

/// Opens a process for query + VM read.
pub fn open_process(pid: u32) -> Result<OwnedHandle, u32> {
    // SAFETY: OpenProcess is a plain syscall wrapper; handle is checked before use.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
    OwnedHandle::new(handle).ok_or_else(last_error)
}

/// Tries to enable SeDebugPrivilege. Returns true when the token holds it.
pub fn enable_debug_privilege() -> bool {
    let mut token: Handle = 0;
    // SAFETY: GetCurrentProcess returns a pseudo handle; `token` is a valid out pointer.
    let ok = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    };
    if ok == 0 {
        return false;
    }
    let Some(token) = OwnedHandle::new(token) else {
        return false;
    };

    let name = wide("SeDebugPrivilege");
    let mut luid = Luid { low: 0, high: 0 };
    // SAFETY: `name` is NUL-terminated and `luid` is a valid out pointer.
    if unsafe { LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut luid) } == 0 {
        return false;
    }

    let state = TokenPrivileges {
        count: 1,
        luid,
        attributes: SE_PRIVILEGE_ENABLED,
    };
    // SAFETY: `state` is a valid TOKEN_PRIVILEGES for one privilege.
    let adjusted = unsafe {
        AdjustTokenPrivileges(
            token.raw(),
            0,
            &state,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    adjusted != 0 && last_error() != ERROR_NOT_ALL_ASSIGNED
}

/// Reads exactly `buffer.len()` bytes from the target at `address`.
pub fn read_memory(process: &OwnedHandle, address: u64, buffer: &mut [u8]) -> bool {
    if buffer.is_empty() {
        return true;
    }
    let mut got = 0usize;
    // SAFETY: `buffer` is writable for its full length and `address` is passed verbatim.
    let ok = unsafe {
        ReadProcessMemory(
            process.raw(),
            address as usize as *const c_void,
            buffer.as_mut_ptr() as *mut c_void,
            buffer.len(),
            &mut got,
        )
    };
    ok != 0 && got == buffer.len()
}

/// One committed or reserved region of target virtual memory.
pub struct Region {
    pub base: u64,
    pub size: usize,
    pub state: u32,
    pub protect: u32,
}

/// Queries one region starting at `address`.
pub fn query_region(process: &OwnedHandle, address: u64) -> Option<Region> {
    let mut mbi = MemoryBasicInformation::zeroed();
    // SAFETY: `mbi` is sized by `size_of`; the kernel writes at most that many bytes.
    let written = unsafe {
        VirtualQueryEx(
            process.raw(),
            address as usize as *const c_void,
            &mut mbi,
            std::mem::size_of::<MemoryBasicInformation>(),
        )
    };
    if written == 0 {
        return None;
    }
    Some(Region {
        base: mbi.base_address as usize as u64,
        size: mbi.region_size,
        state: mbi.state,
        protect: mbi.protect,
    })
}

/// Decodes a NUL-terminated UTF-16 buffer.
fn from_wide(buffer: &[u16]) -> String {
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}

/// NUL-terminated UTF-16 literal helper.
pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
}

/// Snapshot of running processes.
pub fn list_processes() -> Vec<ProcessInfo> {
    let Some(snapshot) = OwnedHandle::new(
        // SAFETY: snapshot handle is validated by OwnedHandle before use.
        unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) },
    ) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut entry = ProcessEntry32W::new();
    // SAFETY: `entry` is a valid out buffer of the expected size.
    if unsafe { Process32FirstW(snapshot.raw(), &mut entry) } == 0 {
        return out;
    }
    loop {
        out.push(ProcessInfo {
            pid: entry.th32_process_id,
            name: from_wide(&entry.sz_exe_file),
        });
        // SAFETY: same valid entry buffer.
        if unsafe { Process32NextW(snapshot.raw(), &mut entry) } == 0 {
            break;
        }
    }
    out
}

/// Finds the first process whose base name matches case-insensitively.
pub fn find_pid_by_name(name: &str) -> Option<u32> {
    list_processes()
        .into_iter()
        .find(|p| p.name.eq_ignore_ascii_case(name))
        .map(|p| p.pid)
}

/// One module loaded in the target process.
#[derive(Debug, Clone)]
pub struct ModuleInfo {
    pub name: String,
    pub path: String,
    pub base: u64,
    pub size: usize,
}

/// Enumerates the target's loaded modules (first entry is the main executable).
pub fn list_modules(pid: u32) -> Result<Vec<ModuleInfo>, u32> {
    // Freshly spawned processes may still be in loader init (ERROR_PARTIAL_COPY),
    // and WOW64 module lists can race with loader updates (ERROR_BAD_LENGTH).
    for attempt in 0..16 {
        // SAFETY: snapshot handle is validated by OwnedHandle before use.
        let Some(snapshot) = OwnedHandle::new(unsafe {
            CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
        }) else {
            let error = last_error();
            if (error == ERROR_BAD_LENGTH || error == ERROR_PARTIAL_COPY) && attempt < 15 {
                std::thread::sleep(std::time::Duration::from_millis(25));
                continue;
            }
            return Err(error);
        };

        let mut entry = ModuleEntry32W::new();
        // SAFETY: `entry` is a valid out buffer of the expected size.
        if unsafe { Module32FirstW(snapshot.raw(), &mut entry) } == 0 {
            let error = last_error();
            if (error == ERROR_BAD_LENGTH || error == ERROR_PARTIAL_COPY) && attempt < 15 {
                std::thread::sleep(std::time::Duration::from_millis(25));
                continue;
            }
            return Err(error);
        }

        let mut out = Vec::new();
        loop {
            out.push(ModuleInfo {
                name: from_wide(&entry.mod_name),
                path: from_wide(&entry.sz_exe_path),
                base: entry.mod_base_addr as usize as u64,
                size: entry.mod_base_size as usize,
            });
            // SAFETY: same valid entry buffer.
            if unsafe { Module32NextW(snapshot.raw(), &mut entry) } == 0 {
                break;
            }
        }
        if !out.is_empty() {
            return Ok(out);
        }
    }
    Err(last_error())
}
