mod signcheck;

use colored::*;
use memchr::memchr;
use once_cell::sync::Lazy;
use rayon::prelude::*;
use regex::bytes::Regex as ByteRegex;
use signcheck::{check_signature, SignStatus};
use std::cell::RefCell;
use std::fs::File;
use std::io::{self, Write};
use std::time::Instant;
use sysinfo::System;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY,
    PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

static RE_URL: Lazy<ByteRegex> = Lazy::new(|| ByteRegex::new(r#"(?i)file:///([a-zA-Z]:/[^ \n\r\t<>|"{}]+?\.exe)"#).unwrap());
static RE_PATH: Lazy<ByteRegex> = Lazy::new(|| ByteRegex::new(r#"(?i)([a-zA-Z]:\\(?:[^\\\/\:\*\?\"<>\| \n\r\t]+\\)*[^\\\/\:\*\?\"<>\| \n\r\t]+\.exe)"#).unwrap());

const CHUNK_SIZE: usize = 10 * 1024 * 1024;

struct ProcessHandle(HANDLE);

impl ProcessHandle {
    fn open(pid: u32) -> Option<Self> {
        let h = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
        if h == 0 { None } else { Some(Self(h)) }
    }
}

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

thread_local! {
    static BUFFER: RefCell<Vec<u8>> = RefCell::new(vec![0u8; CHUNK_SIZE]);
}

fn scan_process_memory(pid: u32) -> Vec<String> {
    let handle = match ProcessHandle::open(pid) {
        Some(h) => h,
        None => return vec![],
    };

    let mut regions = Vec::new();
    let mut addr = 0usize;
    let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };

    while unsafe { VirtualQueryEx(handle.0, addr as *const _, &mut info, size_of::<MEMORY_BASIC_INFORMATION>()) } != 0 {
        let is_readable = (info.Protect & (PAGE_READONLY | PAGE_READWRITE)) != 0;
        let is_not_restricted = (info.Protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0;

        if info.State == MEM_COMMIT && is_readable && is_not_restricted && info.RegionSize > 64 {
            let mut offset = 0;
            while offset < info.RegionSize {
                let size = std::cmp::min(info.RegionSize - offset, CHUNK_SIZE);
                regions.push((info.BaseAddress as usize + offset, size));
                offset += size;
            }
        }
        addr = (info.BaseAddress as usize).wrapping_add(info.RegionSize);
    }

    let found_paths: Vec<String> = regions
        .into_par_iter()
        .flat_map(|(base, size)| {
            BUFFER.with(|buf_cell| {
                let mut buf = buf_cell.borrow_mut();
                let mut read = 0;
                let mut local = Vec::new();

                let success = unsafe {
                    ReadProcessMemory(handle.0, base as *const _, buf.as_mut_ptr() as *mut _, size, &mut read)
                };

                if success != 0 && read > 0 {
                    let data = &buf[..read];
                    if memchr(b':', data).is_some() {
                        for m in RE_URL.find_iter(data).chain(RE_PATH.find_iter(data)) {
                            if let Ok(path) = std::str::from_utf8(m.as_bytes()) {
                                local.push(path.to_string());
                            }
                        }

                        if data.len() >= 2 {
                            let utf16_data: Vec<u16> = data.chunks_exact(2)
                                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                                .collect();
                            if let Ok(utf8_conv) = String::from_utf16(&utf16_data) {
                                let b_conv = utf8_conv.as_bytes();
                                for m in RE_URL.find_iter(b_conv).chain(RE_PATH.find_iter(b_conv)) {
                                    if let Ok(path) = std::str::from_utf8(m.as_bytes()) {
                                        local.push(path.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
                local
            })
        })
        .collect();

    clean_results(found_paths)
}

fn clean_results(mut paths: Vec<String>) -> Vec<String> {
    paths.par_sort_unstable();
    paths.dedup();
    paths.retain(|p| {
        let low = p.to_lowercase();
        !low.contains(r#"c:\windows\"#) && p.len() > 10 && p.chars().all(|c| c.is_ascii_graphic() || c == ' ')
    });
    paths
}

fn main() {
    let start = Instant::now();
    let mut sys = System::new();
    sys.refresh_processes();

    let pids: Vec<u32> = sys.processes()
        .values()
        .filter(|p| p.name().to_lowercase().contains("explorer.exe"))
        .map(|p| p.pid().as_u32())
        .collect();

    let mut all_results = Vec::new();

    if pids.is_empty() {
        println!("{} Explorer not found", "[-]".yellow());
    } else {
        for pid in pids {
            println!("{} Scanning PID: {}", "[+]".green(), pid.to_string().cyan());
            let paths = scan_process_memory(pid);

            if paths.is_empty() {
                println!("  {}", "[-] No traces".bright_black());
            } else {
                let verified: Vec<(String, SignStatus)> = paths.into_par_iter()
                    .map(|p| {
                        let s = check_signature(&p);
                        (p, s)
                    })
                    .collect();

                for (path, status) in &verified {
                    let tag = match status {
                        SignStatus::Signed => "[Signed]".green(),
                        SignStatus::Unsigned => "[Unsigned]".red(),
                        SignStatus::NotFound => "[Not Found]".yellow(),
                    };
                    println!("  {} {} {}", "->".magenta(), tag, path.white());
                }
                all_results.extend(verified);
            }
        }
    }

    println!("\nDone in {:.2}s", start.elapsed().as_secs_f32());
    handle_logging(all_results);
}

fn handle_logging(results: Vec<(String, SignStatus)>) {
    if results.is_empty() { return; }

    print!("\n{} Save logs? (y/n): ", "[?]".blue());
    io::stdout().flush().unwrap();
    let mut input = String::new();
    if io::stdin().read_line(&mut input).is_ok() && input.trim().eq_ignore_ascii_case("y") {
        let mut f_s = File::create("signed.txt").unwrap();
        let mut f_u = File::create("unsigned.txt").unwrap();

        for (path, status) in results {
            match status {
                SignStatus::Signed => writeln!(f_s, "{}", path).ok(),
                SignStatus::Unsigned => writeln!(f_u, "{}", path).ok(),
                _ => None,
            };
        }
        println!("{} Saved.", "[+]".green());
    }
}