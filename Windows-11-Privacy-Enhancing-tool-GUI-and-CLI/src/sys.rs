use std::path::PathBuf;

use crate::policies::{Hive, ServiceStart};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Success,
    Warning,
    Error,
    Debug,
}

impl LogLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            LogLevel::Info => "INFO",
            LogLevel::Success => "SUCCESS",
            LogLevel::Warning => "WARNING",
            LogLevel::Error => "ERROR",
            LogLevel::Debug => "DEBUG",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TimeParts {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl TimeParts {
    pub fn log_timestamp(self) -> String {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }

    pub fn iso_timestamp(self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }

    pub fn file_stamp(self) -> String {
        format!(
            "{:04}{:02}{:02}_{:02}{:02}{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn hms(self) -> String {
        format!("{:02}:{:02}:{:02}", self.hour, self.minute, self.second)
    }
}

pub trait SystemBackend {
    fn is_admin(&self) -> bool;
    fn read_dword(&self, hive: Hive, path: &str, name: &str) -> Option<u32>;
    fn write_dword(&self, hive: Hive, path: &str, name: &str, value: u32) -> Result<(), String>;
    fn delete_reg_value(&self, hive: Hive, path: &str, name: &str) -> Result<(), String>;
    fn query_service_start(&self, name: &str) -> Option<ServiceStart>;
    fn set_service_state(
        &self,
        name: &str,
        start: ServiceStart,
        stop: bool,
    ) -> Result<bool, String>;
    fn query_task_disabled(&self, task_path: &str) -> Option<bool>;
    fn set_task_enabled(&self, task_path: &str, enabled: bool) -> Result<bool, String>;
    fn stop_process_by_name(&self, exe_name: &str) -> Result<usize, String>;
    fn count_installed_bloat(&self) -> Result<usize, String>;
    fn remove_bloatware(
        &self,
        dry_run: bool,
        log: &mut dyn FnMut(LogLevel, &str),
    ) -> Result<usize, String>;
    fn computer_name(&self) -> String;
    fn home_dir(&self) -> PathBuf;
    fn now_parts(&self) -> TimeParts;
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn encode_base64_utf16le(script: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let mut out = String::with_capacity(((bytes.len() + 2) / 3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(not(windows))]
pub fn harden_process_security() {}

#[cfg(not(windows))]
pub fn attach_parent_console_if_needed() {}

#[cfg(windows)]
pub use win_impl::{
    attach_parent_console_if_needed, harden_process_security, run_self_elevated, to_wide, WinSystem,
};

#[cfg(windows)]
mod win_impl {
    use super::*;
    use crate::policies::BLOAT_TARGETS;
    use std::ffi::c_void;
    use std::fs;
    use std::mem::{size_of, zeroed};
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::Command;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_CANCELLED, ERROR_FILE_NOT_FOUND,
        ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Cryptography::{
        BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_DISK, FILE_TYPE_PIPE};
    use windows_sys::Win32::System::Console::{
        AttachConsole, GetStdHandle, SetStdHandle, ATTACH_PARENT_PROCESS, STD_ERROR_HANDLE,
        STD_OUTPUT_HANDLE,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleFileNameW, SetDefaultDllDirectories, SetDllDirectoryW,
        LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegGetValueW, RegOpenKeyExW, RegSetValueExW,
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_CREATE_SUB_KEY, KEY_READ, KEY_SET_VALUE,
        KEY_WOW64_64KEY, REG_DWORD, REG_OPTION_NON_VOLATILE, RRF_RT_REG_DWORD,
    };
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfigW, CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW,
        QueryServiceConfigW, QueryServiceStatus, QUERY_SERVICE_CONFIGW, SC_MANAGER_CONNECT,
        SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG, SERVICE_CONTROL_STOP, SERVICE_DEMAND_START,
        SERVICE_DISABLED, SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
        SERVICE_STATUS, SERVICE_STOP, SERVICE_STOPPED,
    };
    use windows_sys::Win32::System::SystemInformation::{GetLocalTime, GetSystemDirectoryW};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetExitCodeProcess, OpenProcess, OpenProcessToken,
        ProcessImageLoadPolicy, SetProcessMitigationPolicy, TerminateProcess, WaitForSingleObject,
        CREATE_NO_WINDOW, INFINITE, PROCESS_TERMINATE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    pub fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn harden_process_security() {
        unsafe {
            SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
            let empty = [0u16];
            SetDllDirectoryW(empty.as_ptr());

            // Block remote (UNC/SMB) DLLs, low-integrity DLLs, and prefer System32 images.
            let image_load_flags: u32 = 0x1 | 0x2 | 0x4;
            SetProcessMitigationPolicy(
                ProcessImageLoadPolicy,
                &image_load_flags as *const u32 as *const c_void,
                size_of::<u32>(),
            );
        }
    }

    fn is_redirected(handle: HANDLE) -> bool {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return false;
        }
        let ft = unsafe { GetFileType(handle) };
        ft == FILE_TYPE_DISK || ft == FILE_TYPE_PIPE
    }

    pub fn attach_parent_console_if_needed() {
        unsafe {
            let out_h = GetStdHandle(STD_OUTPUT_HANDLE);
            let err_h = GetStdHandle(STD_ERROR_HANDLE);
            let out_redir = is_redirected(out_h);
            let err_redir = is_redirected(err_h);

            if out_redir && err_redir {
                return;
            }
            if AttachConsole(ATTACH_PARENT_PROCESS) != 0 {
                if out_redir {
                    SetStdHandle(STD_OUTPUT_HANDLE, out_h);
                }
                if err_redir {
                    SetStdHandle(STD_ERROR_HANDLE, err_h);
                }
            }
        }
    }

    fn hive_handle(hive: Hive) -> HKEY {
        match hive {
            Hive::Hklm => HKEY_LOCAL_MACHINE,
            Hive::Hkcu => HKEY_CURRENT_USER,
        }
    }

    fn system32_dir() -> Result<PathBuf, String> {
        let mut buf = vec![0u16; 512];
        let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        if len == 0 || (len as usize) >= buf.len() {
            return Err("Could not resolve System32 directory".to_string());
        }
        Ok(PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
    }

    fn system_powershell_path() -> Result<PathBuf, String> {
        Ok(system32_dir()?
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe"))
    }

    fn system_schtasks_path() -> Result<PathBuf, String> {
        Ok(system32_dir()?.join("schtasks.exe"))
    }

    fn current_exe_path() -> Result<String, String> {
        let mut size = 512usize;
        loop {
            let mut buf = vec![0u16; size];
            let len = unsafe { GetModuleFileNameW(null_mut(), buf.as_mut_ptr(), buf.len() as u32) };
            if len == 0 {
                return Err(format!("GetModuleFileNameW failed ({})", unsafe {
                    GetLastError()
                }));
            }
            if (len as usize) < size {
                return Ok(String::from_utf16_lossy(&buf[..len as usize]));
            }
            size *= 2;
            if size > 32_768 {
                return Err("Executable path too long".to_string());
            }
        }
    }

    fn generate_random_hex_token() -> Result<String, String> {
        let mut bytes = [0u8; 16];
        let status = unsafe {
            BCryptGenRandom(
                null_mut(),
                bytes.as_mut_ptr(),
                bytes.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(format!("CSPRNG failure (NTSTATUS 0x{status:08x})"));
        }
        let mut hex = String::with_capacity(32);
        for b in bytes {
            hex.push_str(&format!("{b:02x}"));
        }
        Ok(hex)
    }

    pub fn run_self_elevated(args: &[String]) -> Result<(i32, String), String> {
        let exe = current_exe_path()?;
        let token = generate_random_hex_token()?;

        let run_dir = WinSystem.home_dir().join(".privacy-guard").join("run");
        fs::create_dir_all(&run_dir).map_err(|e| format!("Failed to prepare run dir: {e}"))?;
        let log_path = run_dir.join(format!("run_{token}.log"));

        let mut all_args: Vec<String> = args.to_vec();
        all_args.push("--log-token".to_string());
        all_args.push(token);

        for a in &all_args {
            if a.contains('"') || a.chars().any(char::is_whitespace) {
                return Err("Refusing to elevate with unsafe argument characters".to_string());
            }
        }
        let param_str = all_args.join(" ");

        let verb_w = to_wide("runas");
        let file_w = to_wide(&exe);
        let params_w = to_wide(&param_str);

        let mut sei: SHELLEXECUTEINFOW = unsafe { zeroed() };
        sei.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        sei.lpVerb = verb_w.as_ptr();
        sei.lpFile = file_w.as_ptr();
        sei.lpParameters = params_w.as_ptr();
        sei.nShow = SW_HIDE;

        let ok = unsafe { ShellExecuteExW(&mut sei) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            let _ = fs::remove_file(&log_path);
            if err == ERROR_CANCELLED {
                return Err("Administrator approval was cancelled.".to_string());
            }
            return Err(format!("Elevation failed (Win32 error {err})."));
        }

        let mut exit_code: u32 = 1;
        if !sei.hProcess.is_null() {
            unsafe {
                WaitForSingleObject(sei.hProcess, INFINITE);
                GetExitCodeProcess(sei.hProcess, &mut exit_code);
                CloseHandle(sei.hProcess);
            }
        }

        let output = match fs::symlink_metadata(&log_path) {
            Ok(meta) if meta.file_type().is_file() && meta.len() <= 262_144 => {
                fs::read_to_string(&log_path).unwrap_or_default()
            }
            _ => String::new(),
        };
        let _ = fs::remove_file(&log_path);

        Ok((exit_code as i32, output))
    }

    pub struct WinSystem;

    impl SystemBackend for WinSystem {
        fn is_admin(&self) -> bool {
            unsafe {
                let mut token: HANDLE = null_mut();
                if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                    return false;
                }
                let mut elev: TOKEN_ELEVATION = zeroed();
                let mut ret_len: u32 = 0;
                let ok = GetTokenInformation(
                    token,
                    TokenElevation,
                    &mut elev as *mut TOKEN_ELEVATION as *mut c_void,
                    size_of::<TOKEN_ELEVATION>() as u32,
                    &mut ret_len,
                );
                CloseHandle(token);
                ok != 0 && elev.TokenIsElevated != 0
            }
        }

        fn read_dword(&self, hive: Hive, path: &str, name: &str) -> Option<u32> {
            let path_w = to_wide(path);
            let name_w = to_wide(name);
            unsafe {
                let mut key: HKEY = null_mut();
                let status = RegOpenKeyExW(
                    hive_handle(hive),
                    path_w.as_ptr(),
                    0,
                    KEY_READ | KEY_WOW64_64KEY,
                    &mut key,
                );
                if status != ERROR_SUCCESS {
                    return None;
                }
                let mut value: u32 = 0;
                let mut size: u32 = size_of::<u32>() as u32;
                let res = RegGetValueW(
                    key,
                    null(),
                    name_w.as_ptr(),
                    RRF_RT_REG_DWORD,
                    null_mut(),
                    &mut value as *mut u32 as *mut c_void,
                    &mut size,
                );
                RegCloseKey(key);
                if res == ERROR_SUCCESS {
                    Some(value)
                } else {
                    None
                }
            }
        }

        fn write_dword(&self, hive: Hive, path: &str, name: &str, value: u32) -> Result<(), String> {
            let path_w = to_wide(path);
            let name_w = to_wide(name);
            unsafe {
                let mut key: HKEY = null_mut();
                let status = RegCreateKeyExW(
                    hive_handle(hive),
                    path_w.as_ptr(),
                    0,
                    null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_SET_VALUE | KEY_CREATE_SUB_KEY | KEY_WOW64_64KEY,
                    null(),
                    &mut key,
                    null_mut(),
                );
                if status != ERROR_SUCCESS {
                    return Err(format!("RegCreateKeyExW error {status}"));
                }
                let data = value.to_le_bytes();
                let res = RegSetValueExW(
                    key,
                    name_w.as_ptr(),
                    0,
                    REG_DWORD,
                    data.as_ptr(),
                    data.len() as u32,
                );
                RegCloseKey(key);
                if res == ERROR_SUCCESS {
                    Ok(())
                } else {
                    Err(format!("RegSetValueExW error {res}"))
                }
            }
        }

        fn delete_reg_value(&self, hive: Hive, path: &str, name: &str) -> Result<(), String> {
            let path_w = to_wide(path);
            let name_w = to_wide(name);
            unsafe {
                let mut key: HKEY = null_mut();
                let status = RegOpenKeyExW(
                    hive_handle(hive),
                    path_w.as_ptr(),
                    0,
                    KEY_SET_VALUE | KEY_WOW64_64KEY,
                    &mut key,
                );
                if status == ERROR_FILE_NOT_FOUND {
                    return Ok(());
                }
                if status != ERROR_SUCCESS {
                    return Err(format!("RegOpenKeyExW error {status}"));
                }
                let res = RegDeleteValueW(key, name_w.as_ptr());
                RegCloseKey(key);
                if res == ERROR_SUCCESS || res == ERROR_FILE_NOT_FOUND {
                    Ok(())
                } else {
                    Err(format!("RegDeleteValueW error {res}"))
                }
            }
        }

        fn query_service_start(&self, name: &str) -> Option<ServiceStart> {
            let name_w = to_wide(name);
            unsafe {
                let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
                if scm.is_null() {
                    return None;
                }
                let svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_QUERY_CONFIG);
                if svc.is_null() {
                    CloseServiceHandle(scm);
                    return None;
                }
                let mut needed: u32 = 0;
                QueryServiceConfigW(svc, null_mut(), 0, &mut needed);
                if needed == 0 {
                    CloseServiceHandle(svc);
                    CloseServiceHandle(scm);
                    return None;
                }
                let mut buf = vec![0u8; needed as usize];
                let cfg_ptr = buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW;
                let ok = QueryServiceConfigW(svc, cfg_ptr, needed, &mut needed);
                let result = if ok != 0 {
                    match (*cfg_ptr).dwStartType {
                        SERVICE_DISABLED => Some(ServiceStart::Disabled),
                        SERVICE_DEMAND_START => Some(ServiceStart::Manual),
                        SERVICE_AUTO_START => Some(ServiceStart::Automatic),
                        _ => None,
                    }
                } else {
                    None
                };
                CloseServiceHandle(svc);
                CloseServiceHandle(scm);
                result
            }
        }

        fn set_service_state(
            &self,
            name: &str,
            start: ServiceStart,
            stop: bool,
        ) -> Result<bool, String> {
            let name_w = to_wide(name);
            let start_type = match start {
                ServiceStart::Disabled => SERVICE_DISABLED,
                ServiceStart::Manual => SERVICE_DEMAND_START,
                ServiceStart::Automatic => SERVICE_AUTO_START,
            };
            let access = SERVICE_CHANGE_CONFIG
                | if stop {
                    SERVICE_STOP | SERVICE_QUERY_STATUS
                } else {
                    0
                };

            unsafe {
                let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
                if scm.is_null() {
                    return Err(format!("OpenSCManagerW failed ({})", GetLastError()));
                }
                let svc = OpenServiceW(scm, name_w.as_ptr(), access);
                if svc.is_null() {
                    let err = GetLastError();
                    CloseServiceHandle(scm);
                    if err == ERROR_SERVICE_DOES_NOT_EXIST {
                        return Ok(false);
                    }
                    return Err(format!("OpenServiceW failed ({err})"));
                }

                if stop {
                    let mut status: SERVICE_STATUS = zeroed();
                    if QueryServiceStatus(svc, &mut status) != 0
                        && status.dwCurrentState != SERVICE_STOPPED
                    {
                        let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
                    }
                }

                let ok = ChangeServiceConfigW(
                    svc,
                    SERVICE_NO_CHANGE,
                    start_type,
                    SERVICE_NO_CHANGE,
                    null(),
                    null(),
                    null_mut(),
                    null(),
                    null(),
                    null(),
                    null(),
                );
                let err = if ok == 0 { Some(GetLastError()) } else { None };
                CloseServiceHandle(svc);
                CloseServiceHandle(scm);

                match err {
                    None => Ok(true),
                    Some(code) => Err(format!("ChangeServiceConfigW failed ({code})")),
                }
            }
        }

        fn query_task_disabled(&self, task_path: &str) -> Option<bool> {
            let exe = system_schtasks_path().ok()?;
            let out = Command::new(exe)
                .args(["/Query", "/TN", task_path, "/FO", "CSV", "/NH"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            Some(text.contains("\"disabled\""))
        }

        fn set_task_enabled(&self, task_path: &str, enabled: bool) -> Result<bool, String> {
            let exe = system_schtasks_path()?;
            let flag = if enabled { "/Enable" } else { "/Disable" };
            let out = Command::new(exe)
                .args(["/Change", "/TN", task_path, flag])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("Failed to invoke schtasks.exe: {e}"))?;
            if out.status.success() {
                return Ok(true);
            }
            let err_txt = String::from_utf8_lossy(&out.stderr).trim().to_string();
            // Task missing on this Windows edition/build is non-fatal.
            if err_txt.to_ascii_lowercase().contains("cannot find")
                || err_txt.to_ascii_lowercase().contains("does not exist")
            {
                return Ok(false);
            }
            Err(if err_txt.is_empty() {
                format!("schtasks exited with {:?}", out.status.code())
            } else {
                err_txt
            })
        }

        fn stop_process_by_name(&self, exe_name: &str) -> Result<usize, String> {
            let mut stopped = 0usize;
            unsafe {
                let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                    return Err(format!("CreateToolhelp32Snapshot failed ({})", GetLastError()));
                }
                let mut entry: PROCESSENTRY32W = zeroed();
                entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
                if Process32FirstW(snap, &mut entry) != 0 {
                    loop {
                        let nul = entry
                            .szExeFile
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(entry.szExeFile.len());
                        let name = String::from_utf16_lossy(&entry.szExeFile[..nul]);
                        if name.eq_ignore_ascii_case(exe_name) {
                            let proc_h = OpenProcess(PROCESS_TERMINATE, 0, entry.th32ProcessID);
                            if !proc_h.is_null() {
                                if TerminateProcess(proc_h, 1) != 0 {
                                    stopped += 1;
                                }
                                CloseHandle(proc_h);
                            }
                        }
                        if Process32NextW(snap, &mut entry) == 0 {
                            break;
                        }
                    }
                }
                CloseHandle(snap);
            }
            Ok(stopped)
        }

        fn count_installed_bloat(&self) -> Result<usize, String> {
            let ps = system_powershell_path()?;
            let names = BLOAT_TARGETS
                .iter()
                .map(|n| format!("'{n}'"))
                .collect::<Vec<_>>()
                .join(",");
            let script = format!(
                "$t=@({names});(Get-AppxPackage -ErrorAction SilentlyContinue|Where-Object{{$t -contains $_.Name}}).Count"
            );
            let encoded = encode_base64_utf16le(&script);
            let out = Command::new(ps)
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-EncodedCommand",
                    &encoded,
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("Failed to query AppX packages: {e}"))?;

            let stdout = String::from_utf8_lossy(&out.stdout);
            let count = stdout
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .and_then(|l| l.trim().parse::<usize>().ok())
                .unwrap_or(0);
            Ok(count)
        }

        fn remove_bloatware(
            &self,
            dry_run: bool,
            log: &mut dyn FnMut(LogLevel, &str),
        ) -> Result<usize, String> {
            let ps = system_powershell_path()?;
            let names = BLOAT_TARGETS
                .iter()
                .map(|n| format!("'{n}'"))
                .collect::<Vec<_>>()
                .join(",");
            let dry_flag = if dry_run { "$true" } else { "$false" };
            let script = format!(
                r#"$targets = @({names})
$dry = {dry_flag}
$removed = 0
foreach ($name in $targets) {{
    $apps = @(Get-AppxPackage -Name $name -ErrorAction SilentlyContinue)
    if ($apps.Count -eq 0) {{ $apps = @(Get-AppxPackage -Name "$name*" -ErrorAction SilentlyContinue) }}
    $prov = @()
    try {{
        $prov = @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object {{ $_.DisplayName -eq $name -or $_.DisplayName -like "$name*" }})
    }} catch {{}}
    if ($dry) {{
        if ($apps.Count -gt 0 -or $prov.Count -gt 0) {{
            Write-Output "DEBUG|DRY-RUN: would remove $name ($($apps.Count) installed, $($prov.Count) provisioned)"
        }}
        continue
    }}
    foreach ($app in $apps) {{
        try {{
            Remove-AppxPackage -Package $app.PackageFullName -ErrorAction Stop
            $removed++
            Write-Output "DEBUG|Removed AppX: $($app.Name)"
        }} catch {{
            try {{
                Remove-AppxPackage -Package $app.PackageFullName -AllUsers -ErrorAction Stop
                $removed++
                Write-Output "DEBUG|Removed AppX (all users): $($app.Name)"
            }} catch {{
                Write-Output "WARN|Could not remove $($app.Name): $($_.Exception.Message)"
            }}
        }}
    }}
    foreach ($p in $prov) {{
        try {{
            Remove-AppxProvisionedPackage -Online -PackageName $p.PackageName -ErrorAction Stop | Out-Null
            Write-Output "DEBUG|Removed provisioned: $($p.DisplayName)"
        }} catch {{
            Write-Output "WARN|Could not remove provisioned $($p.DisplayName): $($_.Exception.Message)"
        }}
    }}
}}
Write-Output "COUNT|$removed""#
            );

            let encoded = encode_base64_utf16le(&script);
            let out = Command::new(ps)
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-EncodedCommand",
                    &encoded,
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("Failed to invoke AppX removal: {e}"))?;

            let mut removed = 0usize;
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if let Some(rest) = line.strip_prefix("DEBUG|") {
                    log(LogLevel::Debug, rest);
                } else if let Some(rest) = line.strip_prefix("WARN|") {
                    log(LogLevel::Warning, rest);
                } else if let Some(rest) = line.strip_prefix("COUNT|") {
                    removed = rest.trim().parse().unwrap_or(0);
                }
            }
            Ok(removed)
        }

        fn computer_name(&self) -> String {
            std::env::var("COMPUTERNAME").unwrap_or_else(|_| "UNKNOWN".to_string())
        }

        fn home_dir(&self) -> PathBuf {
            std::env::var_os("USERPROFILE")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."))
        }

        fn now_parts(&self) -> TimeParts {
            unsafe {
                let mut st = zeroed();
                GetLocalTime(&mut st);
                TimeParts {
                    year: st.wYear,
                    month: st.wMonth as u8,
                    day: st.wDay as u8,
                    hour: st.wHour as u8,
                    minute: st.wMinute as u8,
                    second: st.wSecond as u8,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_utf16le_base64() {
        assert_eq!(encode_base64_utf16le("hi"), "aABpAA==");
    }
}
