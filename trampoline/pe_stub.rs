#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr::null;
use core::ptr::null_mut;

const HEAP_ZERO_MEMORY: u32 = 0x0000_0008;
const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const STD_ERROR_HANDLE: u32 = (-12i32) as u32;
const INFINITE: u32 = 0xFFFF_FFFF;
const PATH_BUF_CHARS: usize = 32768;
const CMDLINE_BUF_CHARS: usize = 65536;

#[repr(C)]
#[allow(dead_code)]
struct StartupInfoW {
    cb: u32,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: u32,
    dw_y: u32,
    dw_x_size: u32,
    dw_y_size: u32,
    dw_x_count_chars: u32,
    dw_y_count_chars: u32,
    dw_fill_attribute: u32,
    dw_flags: u32,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: *mut c_void,
    h_std_output: *mut c_void,
    h_std_error: *mut c_void,
}

#[repr(C)]
#[allow(dead_code)]
struct ProcessInformation {
    h_process: *mut c_void,
    h_thread: *mut c_void,
    dw_process_id: u32,
    dw_thread_id: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleFileNameW(h_module: *mut c_void, lp_filename: *mut u16, n_size: u32) -> u32;
    fn GetCommandLineW() -> *const u16;
    fn GetEnvironmentVariableW(lp_name: *const u16, lp_buffer: *mut u16, n_size: u32) -> u32;
    fn GetFileAttributesW(lp_file_name: *const u16) -> u32;
    fn GetProcessHeap() -> *mut c_void;
    fn HeapAlloc(h_heap: *mut c_void, dw_flags: u32, dw_bytes: usize) -> *mut c_void;
    fn GetStdHandle(n_std_handle: u32) -> *mut c_void;
    fn WriteFile(
        h_file: *mut c_void,
        lp_buffer: *const u8,
        n_number_of_bytes_to_write: u32,
        lp_number_of_bytes_written: *mut u32,
        lp_overlapped: *mut c_void,
    ) -> i32;
    fn CreateProcessW(
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        lp_process_attributes: *const c_void,
        lp_thread_attributes: *const c_void,
        b_inherit_handles: i32,
        dw_creation_flags: u32,
        lp_environment: *const c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *const StartupInfoW,
        lp_process_information: *mut ProcessInformation,
    ) -> i32;
    fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
    fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
    fn ExitProcess(u_exit_code: u32) -> !;
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { ExitProcess(127) }
}

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

/// Stub SEH handler referenced by prebuilt `libcore` `.pdata`/`.xdata` metadata on MSVC.
/// Returns `1` (`ExceptionContinueSearch`) so any hardware/OS exception inside a `libcore` frame
/// continues standard Windows SEH termination instead of resuming at the faulting instruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __CxxFrameHandler3(
    _exception_record: *mut c_void,
    _establisher_frame: *mut c_void,
    _context_record: *mut c_void,
    _dispatcher_context: *mut c_void,
) -> i32 {
    1
}

#[unsafe(no_mangle)]
#[allow(unknown_lints, suspicious_runtime_symbol_definitions)]
pub unsafe extern "C" fn wcslen(s: *const u16) -> usize {
    let mut len = 0;
    while unsafe { core::ptr::read_volatile(s.add(len)) } != 0 {
        len += 1;
    }
    len
}

#[unsafe(no_mangle)]
#[allow(unknown_lints, suspicious_runtime_symbol_definitions)]
pub unsafe extern "C" fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    let mut i = 0;
    while i < n {
        unsafe {
            let b = core::ptr::read_volatile(src.add(i));
            core::ptr::write_volatile(dst.add(i), b);
        }
        i += 1;
    }
    dst
}

#[unsafe(no_mangle)]
#[allow(unknown_lints, suspicious_runtime_symbol_definitions)]
pub unsafe extern "C" fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    if (dst as usize) <= (src as usize) {
        let mut i = 0;
        while i < n {
            unsafe {
                let b = core::ptr::read_volatile(src.add(i));
                core::ptr::write_volatile(dst.add(i), b);
            }
            i += 1;
        }
    } else {
        let mut i = n;
        while i > 0 {
            i -= 1;
            unsafe {
                let b = core::ptr::read_volatile(src.add(i));
                core::ptr::write_volatile(dst.add(i), b);
            }
        }
    }
    dst
}

#[unsafe(no_mangle)]
#[allow(unknown_lints, suspicious_runtime_symbol_definitions)]
pub unsafe extern "C" fn memset(dst: *mut u8, val: i32, n: usize) -> *mut u8 {
    let byte = val as u8;
    let mut i = 0;
    while i < n {
        unsafe {
            core::ptr::write_volatile(dst.add(i), byte);
        }
        i += 1;
    }
    dst
}

#[unsafe(no_mangle)]
#[allow(unknown_lints, suspicious_runtime_symbol_definitions)]
pub unsafe extern "C" fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    let mut i = 0;
    while i < n {
        let va = unsafe { core::ptr::read_volatile(a.add(i)) };
        let vb = unsafe { core::ptr::read_volatile(b.add(i)) };
        if va != vb {
            return (va as i32) - (vb as i32);
        }
        i += 1;
    }
    0
}

const fn ascii_utf16<const N: usize>(s: &[u8]) -> [u16; N] {
    assert!(s.len() == N);
    let mut out = [0u16; N];
    let mut i = 0;
    while i < N {
        out[i] = s[i] as u16;
        i += 1;
    }
    out
}

const fn ascii_utf16_nul<const N: usize>(s: &[u8]) -> [u16; N] {
    assert!(s.len() + 1 == N);
    let mut out = [0u16; N];
    let mut i = 0;
    while i < s.len() {
        out[i] = s[i] as u16;
        i += 1;
    }
    out
}

const ENV_USERPROFILE: [u16; b"USERPROFILE".len() + 1] = ascii_utf16_nul(b"USERPROFILE");
const ENV_LOCALAPPDATA: [u16; b"LOCALAPPDATA".len() + 1] = ascii_utf16_nul(b"LOCALAPPDATA");
const ENV_PATH: [u16; b"PATH".len() + 1] = ascii_utf16_nul(b"PATH");
const REL_USERPROFILE_SHARDC: [u16; b"\\.shardc\\bin\\shardc.exe".len()] =
    ascii_utf16(b"\\.shardc\\bin\\shardc.exe");
const REL_LOCALAPPDATA_SHARDC: [u16; b"\\shardc\\client\\bin\\shardc.exe".len()] =
    ascii_utf16(b"\\shardc\\client\\bin\\shardc.exe");
const SHARDC_EXE_SUFFIX: [u16; b"\\shardc.exe".len()] = ascii_utf16(b"\\shardc.exe");
const SUBCMD_AND_SEP: [u16; b" __internal-exec-stub ".len()] =
    ascii_utf16(b" __internal-exec-stub ");
const DOUBLE_DASH: [u16; b" --".len()] = ascii_utf16(b" --");

const ERR_SELF_PATH: &[u8] = b"shardc-pe-stub: failed to resolve executable path\r\n";
const ERR_NO_SHARDC: &[u8] =
    b"shardc-pe-stub: could not locate shardc.exe; install shardc or run shardc hydrate\r\n";
const ERR_LAUNCH: &[u8] = b"shardc-pe-stub: failed to launch shardc.exe\r\n";

fn write_stderr(msg: &[u8]) {
    unsafe {
        let h = GetStdHandle(STD_ERROR_HANDLE);
        if !h.is_null() && h != (-1isize) as *mut c_void {
            let mut written: u32 = 0;
            let _ = WriteFile(h, msg.as_ptr(), msg.len() as u32, &mut written, null_mut());
        }
    }
}

fn fail(msg: &[u8]) -> ! {
    write_stderr(msg);
    unsafe { ExitProcess(127) }
}

unsafe fn alloc_u16_slice<'a>(heap: *mut c_void, len: usize) -> &'a mut [u16] {
    let bytes = len * core::mem::size_of::<u16>();
    let ptr = unsafe { HeapAlloc(heap, HEAP_ZERO_MEMORY, bytes) } as *mut u16;
    if ptr.is_null() {
        unsafe { ExitProcess(127) }
    }
    unsafe { core::slice::from_raw_parts_mut(ptr, len) }
}

fn is_regular_file(path_nul: &[u16]) -> bool {
    let attrs = unsafe { GetFileAttributesW(path_nul.as_ptr()) };
    attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0
}

#[inline]
fn fold_ascii_and_slash(ch: u16) -> u16 {
    if ch == b'/' as u16 {
        b'\\' as u16
    } else if ch >= b'A' as u16 && ch <= b'Z' as u16 {
        ch + 32
    } else {
        ch
    }
}

fn normalize_win_prefix(p: &[u16]) -> (bool, &[u16]) {
    if p.len() >= 8
        && is_sep(p[0])
        && is_sep(p[1])
        && p[2] == b'?' as u16
        && is_sep(p[3])
        && fold_ascii_and_slash(p[4]) == b'u' as u16
        && fold_ascii_and_slash(p[5]) == b'n' as u16
        && fold_ascii_and_slash(p[6]) == b'c' as u16
        && is_sep(p[7])
    {
        return (true, &p[8..]);
    }
    if p.len() >= 4
        && is_sep(p[0])
        && is_sep(p[1])
        && (p[2] == b'?' as u16 || p[2] == b'.' as u16)
        && is_sep(p[3])
    {
        return (false, &p[4..]);
    }
    if p.len() >= 2 && is_sep(p[0]) && is_sep(p[1]) {
        return (true, &p[2..]);
    }
    (false, p)
}

fn paths_equal_ascii_ci(a: &[u16], b: &[u16]) -> bool {
    let (a_unc, a) = normalize_win_prefix(a);
    let (b_unc, b) = normalize_win_prefix(b);
    if a_unc != b_unc || a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if fold_ascii_and_slash(a[i]) != fold_ascii_and_slash(b[i]) {
            return false;
        }
        i += 1;
    }
    true
}

fn is_sep(ch: u16) -> bool {
    ch == b'\\' as u16 || ch == b'/' as u16
}

fn is_ascii_alpha(ch: u16) -> bool {
    (ch >= b'A' as u16 && ch <= b'Z' as u16) || (ch >= b'a' as u16 && ch <= b'z' as u16)
}

fn is_absolute_dir(dir: &[u16]) -> bool {
    if dir.len() >= 3 && is_ascii_alpha(dir[0]) && dir[1] == b':' as u16 && is_sep(dir[2]) {
        return true;
    }
    dir.len() >= 3 && dir[0] == b'\\' as u16 && dir[1] == b'\\' as u16
}

fn join_and_check_candidate(
    base: &[u16],
    suffix_with_leading_slash: &[u16],
    cand_buf: &mut [u16],
    self_path: &[u16],
) -> Option<usize> {
    let mut base_len = base.len();
    while base_len > 0 && is_sep(base[base_len - 1]) {
        // Keep drive root separator (e.g. `C:\`) only as non-trailing? No, stripping trailing
        // slash works because `suffix_with_leading_slash` begins with `\`: `C:` + `\shardc.exe` -> `C:\shardc.exe`.
        // For UNC `\\server\share\`, stripping trailing `\` gives `\\server\share` + `\shardc.exe`.
        if base_len == 2 && base[0] == b'\\' as u16 && base[1] == b'\\' as u16 {
            break;
        }
        base_len -= 1;
    }
    if base_len == 0 {
        return None;
    }
    let total_len = base_len + suffix_with_leading_slash.len();
    if total_len + 1 > cand_buf.len() {
        return None;
    }
    let mut i = 0;
    while i < base_len {
        cand_buf[i] = base[i];
        i += 1;
    }
    let mut j = 0;
    while j < suffix_with_leading_slash.len() {
        cand_buf[base_len + j] = suffix_with_leading_slash[j];
        j += 1;
    }
    cand_buf[total_len] = 0;

    if is_regular_file(&cand_buf[..=total_len])
        && !paths_equal_ascii_ci(&cand_buf[..total_len], self_path)
    {
        Some(total_len)
    } else {
        None
    }
}

fn try_env_candidate(
    var_name: &[u16],
    suffix_with_leading_slash: &[u16],
    env_buf: &mut [u16],
    cand_buf: &mut [u16],
    self_path: &[u16],
) -> Option<usize> {
    let len = unsafe {
        GetEnvironmentVariableW(var_name.as_ptr(), env_buf.as_mut_ptr(), env_buf.len() as u32)
    } as usize;
    if len == 0 || len >= env_buf.len() {
        return None;
    }
    if !is_absolute_dir(&env_buf[..len]) {
        return None;
    }
    join_and_check_candidate(&env_buf[..len], suffix_with_leading_slash, cand_buf, self_path)
}

fn trim_path_entry(mut seg: &[u16]) -> &[u16] {
    while !seg.is_empty() && seg[0] == b' ' as u16 {
        seg = &seg[1..];
    }
    while !seg.is_empty() && seg[seg.len() - 1] == b' ' as u16 {
        seg = &seg[..seg.len() - 1];
    }
    while !seg.is_empty() && seg[0] == b'"' as u16 {
        seg = &seg[1..];
    }
    while !seg.is_empty() && seg[seg.len() - 1] == b'"' as u16 {
        seg = &seg[..seg.len() - 1];
    }
    while !seg.is_empty() && seg[0] == b' ' as u16 {
        seg = &seg[1..];
    }
    while !seg.is_empty() && seg[seg.len() - 1] == b' ' as u16 {
        seg = &seg[..seg.len() - 1];
    }
    seg
}

fn resolve_shardc_exe(
    env_buf: &mut [u16],
    cand_buf: &mut [u16],
    self_path: &[u16],
) -> Option<usize> {
    if let Some(len) = try_env_candidate(
        &ENV_USERPROFILE,
        &REL_USERPROFILE_SHARDC,
        env_buf,
        cand_buf,
        self_path,
    ) {
        return Some(len);
    }

    if let Some(len) = try_env_candidate(
        &ENV_LOCALAPPDATA,
        &REL_LOCALAPPDATA_SHARDC,
        env_buf,
        cand_buf,
        self_path,
    ) {
        return Some(len);
    }

    let path_len = unsafe {
        GetEnvironmentVariableW(ENV_PATH.as_ptr(), env_buf.as_mut_ptr(), env_buf.len() as u32)
    } as usize;
    if path_len == 0 || path_len >= env_buf.len() {
        return None;
    }

    let path_val = &env_buf[..path_len];
    let mut start = 0usize;
    while start <= path_val.len() {
        let mut end = start;
        while end < path_val.len() && path_val[end] != b';' as u16 {
            end += 1;
        }
        let seg = trim_path_entry(&path_val[start..end]);
        if is_absolute_dir(seg) {
            if let Some(found_len) =
                join_and_check_candidate(seg, &SHARDC_EXE_SUFFIX, cand_buf, self_path)
            {
                return Some(found_len);
            }
        }
        if end == path_val.len() {
            break;
        }
        start = end + 1;
    }
    None
}

unsafe fn extract_rest_args<'a>(cmd_ptr: *const u16) -> &'a [u16] {
    if cmd_ptr.is_null() {
        return &[];
    }
    let mut idx = 0usize;
    let mut in_quotes = false;
    loop {
        let ch = unsafe { core::ptr::read_volatile(cmd_ptr.add(idx)) };
        if ch == 0 {
            break;
        }
        if ch == b'"' as u16 {
            in_quotes = !in_quotes;
            idx += 1;
            continue;
        }
        if !in_quotes && (ch == b' ' as u16 || ch == b'\t' as u16) {
            break;
        }
        idx += 1;
    }
    loop {
        let ch = unsafe { core::ptr::read_volatile(cmd_ptr.add(idx)) };
        if ch != b' ' as u16 && ch != b'\t' as u16 {
            break;
        }
        idx += 1;
    }
    let start_ptr = unsafe { cmd_ptr.add(idx) };
    let mut rest_len = 0usize;
    while unsafe { core::ptr::read_volatile(start_ptr.add(rest_len)) } != 0 {
        rest_len += 1;
    }
    unsafe { core::slice::from_raw_parts(start_ptr, rest_len) }
}

struct CmdWriter<'a> {
    buf: &'a mut [u16],
    pos: usize,
}

impl<'a> CmdWriter<'a> {
    fn new(buf: &'a mut [u16]) -> Self {
        Self { buf, pos: 0 }
    }

    fn push_u16(&mut self, ch: u16) -> bool {
        // Reserve 1 slot for trailing NUL.
        if self.pos + 1 >= self.buf.len() {
            return false;
        }
        self.buf[self.pos] = ch;
        self.pos += 1;
        true
    }

    fn push_slice(&mut self, s: &[u16]) -> bool {
        if self.pos + s.len() + 1 > self.buf.len() {
            return false;
        }
        let mut i = 0;
        while i < s.len() {
            self.buf[self.pos + i] = s[i];
            i += 1;
        }
        self.pos += s.len();
        true
    }

    fn push_windows_quoted(&mut self, arg: &[u16]) -> bool {
        if !self.push_u16(b'"' as u16) {
            return false;
        }
        let mut backslashes = 0usize;
        let mut i = 0;
        while i < arg.len() {
            let ch = arg[i];
            if ch == b'\\' as u16 {
                backslashes += 1;
            } else if ch == b'"' as u16 {
                let mut k = 0;
                while k < backslashes * 2 + 1 {
                    if !self.push_u16(b'\\' as u16) {
                        return false;
                    }
                    k += 1;
                }
                if !self.push_u16(b'"' as u16) {
                    return false;
                }
                backslashes = 0;
            } else {
                let mut k = 0;
                while k < backslashes {
                    if !self.push_u16(b'\\' as u16) {
                        return false;
                    }
                    k += 1;
                }
                if !self.push_u16(ch) {
                    return false;
                }
                backslashes = 0;
            }
            i += 1;
        }
        let mut k = 0;
        while k < backslashes * 2 {
            if !self.push_u16(b'\\' as u16) {
                return false;
            }
            k += 1;
        }
        self.push_u16(b'"' as u16)
    }

    fn finish(self) -> bool {
        if self.pos >= self.buf.len() {
            return false;
        }
        self.buf[self.pos] = 0;
        true
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn mainCRTStartup() -> ! {
    unsafe {
        let heap = GetProcessHeap();
        if heap.is_null() {
            ExitProcess(127);
        }

        let self_buf = alloc_u16_slice(heap, PATH_BUF_CHARS);
        let self_len = GetModuleFileNameW(null_mut(), self_buf.as_mut_ptr(), PATH_BUF_CHARS as u32);
        if self_len == 0 || self_len >= (PATH_BUF_CHARS as u32 - 1) {
            fail(ERR_SELF_PATH);
        }
        let self_path = &self_buf[..self_len as usize];

        let rest_args = extract_rest_args(GetCommandLineW());

        let env_buf = alloc_u16_slice(heap, PATH_BUF_CHARS);
        let cand_buf = alloc_u16_slice(heap, PATH_BUF_CHARS);
        let Some(shardc_len) = resolve_shardc_exe(env_buf, cand_buf, self_path) else {
            fail(ERR_NO_SHARDC);
        };
        let shardc_exe = &cand_buf[..shardc_len];
        let shardc_exe_nul = &cand_buf[..=shardc_len];

        let cmd_buf = alloc_u16_slice(heap, CMDLINE_BUF_CHARS);
        let mut writer = CmdWriter::new(cmd_buf);
        if !writer.push_windows_quoted(shardc_exe)
            || !writer.push_slice(&SUBCMD_AND_SEP)
            || !writer.push_windows_quoted(self_path)
            || !writer.push_slice(&DOUBLE_DASH)
        {
            ExitProcess(127);
        }
        if !rest_args.is_empty()
            && (!writer.push_u16(b' ' as u16) || !writer.push_slice(rest_args))
        {
            ExitProcess(127);
        }
        if !writer.finish() {
            ExitProcess(127);
        }

        let mut startup_info: StartupInfoW = core::mem::zeroed();
        startup_info.cb = core::mem::size_of::<StartupInfoW>() as u32;
        let mut proc_info: ProcessInformation = core::mem::zeroed();

        let ok = CreateProcessW(
            shardc_exe_nul.as_ptr(),
            cmd_buf.as_mut_ptr(),
            null(),
            null(),
            1,
            0,
            null(),
            null(),
            &startup_info,
            &mut proc_info,
        );
        if ok == 0 {
            fail(ERR_LAUNCH);
        }

        let _ = CloseHandle(proc_info.h_thread);
        let _ = WaitForSingleObject(proc_info.h_process, INFINITE);
        let mut exit_code: u32 = 127;
        let _ = GetExitCodeProcess(proc_info.h_process, &mut exit_code);
        let _ = CloseHandle(proc_info.h_process);
        ExitProcess(exit_code);
    }
}
