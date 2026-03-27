use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO,
    WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_UI_NONE,
};

pub enum SignStatus {
    Signed,
    Unsigned,
    NotFound,
}

pub fn check_signature(path_str: &str) -> SignStatus {
    let clean_path = path_str
        .trim_start_matches("file:///")
        .replace("%20", " ")
        .replace('/', "\\");

    if !Path::new(&clean_path).exists() {
        return SignStatus::NotFound;
    }

    let wide_path: Vec<u16> = OsStr::new(&clean_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide_path.as_ptr(),
        hFile: INVALID_HANDLE_VALUE as HANDLE,
        pgKnownSubject: std::ptr::null_mut(),
    };

    let mut trust_data: WINTRUST_DATA = unsafe { std::mem::zeroed() };
    trust_data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
    trust_data.dwUIChoice = WTD_UI_NONE;
    trust_data.fdwRevocationChecks = WTD_REVOCATION_CHECK_NONE;
    trust_data.dwUnionChoice = WTD_CHOICE_FILE;
    trust_data.Anonymous.pFile = &mut file_info;

    let mut action_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;

    let result = unsafe {
        WinVerifyTrust(
            0,
            &mut action_guid,
            &mut trust_data as *mut _ as *mut _,
        )
    };

    if result == 0 {
        SignStatus::Signed
    } else {
        SignStatus::Unsigned
    }
}