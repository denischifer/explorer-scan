mod signcheck;

use colored::*;
use memchr::memchr;
use once_cell::sync::Lazy;
use rayon::prelude::*;
use regex::Regex;
use signcheck::{check_signature, SignStatus};
use std::cell::RefCell;
use std::fs::File;
use std::io::{self, Write};
use std::time::Instant;
use sysinfo::System;
use windows_sys::Win32::Foundation::{CloseHandle, FALSE};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY,
    PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

static REGEX_URL: Lazy<Regex> = Lazy::new(|| Regex::new(r#"(?i)file:///([a-zA-Z]:/[^ \n\r\t<>|"{}]+?\.exe)"#).unwrap());
static REGEX_PATH: Lazy<Regex> = Lazy::new(|| Regex::new(r#"(?i)([a-zA-Z]:\\(?:[^\\\/\:\*\?\"<>\| \n\r\t]+\\)*[^\\\/\:\*\?\"<>\| \n\r\t]+\.exe)"#).unwrap());

const CHUNK_SIZE: usize = 10 * 1024 * 1024;

thread_local! {
    static BUFFER: RefCell<Vec<u8>> = RefCell::new(vec![0u8; CHUNK_SIZE]);
    static STRING_BUF: RefCell<String> = RefCell::new(String::with_capacity(CHUNK_SIZE));
}

struct MemoryRegion {
    base_address: *const std::ffi::c_void,
    size: usize,
}
unsafe impl Send for MemoryRegion {}
unsafe impl Sync for MemoryRegion {}

fn scan_memory(process_id: u32) -> Vec<String> {
    // регулярки
    let mut regions = Vec::with_capacity(2048);
    unsafe {
        let h_proc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, process_id);
        if h_proc == 0 { return vec![]; }

        let mut addr = 0usize;
        let mut info: MEMORY_BASIC_INFORMATION = std::mem::zeroed();

        while VirtualQueryEx(h_proc, addr as *const _, &mut info, std::mem::size_of::<MEMORY_BASIC_INFORMATION>()) != 0 {
            if info.State == MEM_COMMIT
                && (info.Protect & (PAGE_READONLY | PAGE_READWRITE)) != 0
                && (info.Protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0
                && info.RegionSize > 64
            {
                let mut current_offset = 0;
                while current_offset < info.RegionSize {
                    let chunk_len = std::cmp::min(info.RegionSize - current_offset, CHUNK_SIZE);
                    regions.push(MemoryRegion {
                        base_address: (info.BaseAddress as usize + current_offset) as *const _,
                        size: chunk_len,
                    });
                    current_offset += chunk_len;
                }
            }
            addr = (info.BaseAddress as usize).wrapping_add(info.RegionSize);
        }

        let results: Vec<String> = regions
            .into_par_iter()
            .flat_map(|reg| {
                BUFFER.with(|buf_cell| {
                    let mut buf = buf_cell.borrow_mut();
                    let mut read = 0;
                    let mut local_found = Vec::new();

                    if ReadProcessMemory(h_proc, reg.base_address, buf.as_mut_ptr() as *mut _, reg.size, &mut read) != 0 {
                        let data = &buf[..read];

                        if memchr(b':', data).is_some() {
                            STRING_BUF.with(|s_cell| {
                                let mut s = s_cell.borrow_mut();

                                s.clear();
                                s.push_str(&String::from_utf8_lossy(data));
                                for m in REGEX_URL.find_iter(&s) { local_found.push(m.as_str().to_string()); }
                                for m in REGEX_PATH.find_iter(&s) { local_found.push(m.as_str().to_string()); }

                                // UTF-16
                                if data.len() >= 2 {
                                    s.clear();
                                    let utf16_iter = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
                                    s.push_str(&String::from_utf16_lossy(&utf16_iter.collect::<Vec<_>>()));
                                    for m in REGEX_URL.find_iter(&s) { local_found.push(m.as_str().to_string()); }
                                    for m in REGEX_PATH.find_iter(&s) { local_found.push(m.as_str().to_string()); }
                                }
                            });
                        }
                    }
                    local_found
                })
            })
            .collect();

        CloseHandle(h_proc);

        let mut final_res = results;
        final_res.par_sort_unstable();
        final_res.dedup();
        final_res.retain(|path| {
            let lp = path.to_lowercase();
            !lp.contains(r#"c:\windows\"#)
                && !path.contains('\u{FFFD}')
                && path.len() > 10
                && path.as_bytes().iter().all(|&b| b.is_ascii_graphic() || b == b' ')
        });
        final_res
    }
}

fn main() {
    let timer_start = Instant::now();
    let mut sys = System::new();
    sys.refresh_processes();

    let explorer_pids: Vec<u32> = sys.processes()
        .values()
        .filter(|p| p.name().to_lowercase().contains("explorer.exe"))
        .map(|p| p.pid().as_u32())
        .collect();

    let mut results_to_log = Vec::new();

    if explorer_pids.is_empty() {
        println!("{} {}", "[-]".yellow(), "Explorer.exe not found".white());
    } else {
        for pid in explorer_pids {
            println!("{} {}: {}", "[+]".green(), "explorer.exe".cyan(), pid);
            let found_paths = scan_memory(pid);

            if found_paths.is_empty() {
                println!("  {}", "[-] No traces found".bright_black());
            } else {
                let current_batch: Vec<(String, SignStatus)> = found_paths
                    .into_par_iter()
                    .map(|path| {
                        let status = check_signature(&path);
                        (path, status)
                    })
                    .collect();

                for (path, status) in &current_batch {
                    let status_str = match status {
                        SignStatus::Signed => "[Signed]".green(),
                        SignStatus::Unsigned => "[Unsigned]".red(),
                        SignStatus::NotFound => "[Not Found]".yellow(),
                    };
                    println!("  {} {} {}", "->".red(), status_str, path.cyan());
                }
                results_to_log.extend(current_batch);
            }
        }
    }

    println!("\nExecution time: {:.2}s", timer_start.elapsed().as_secs_f32());

    print!("\n{} Log to file? (y/n): ", "[?]".blue());
    io::stdout().flush().ok();
    let mut input = String::new();
    if io::stdin().read_line(&mut input).is_ok() && input.trim().eq_ignore_ascii_case("y") {
        let mut f_s = File::create("explorer-signed.txt").unwrap();
        let mut f_u = File::create("explorer-unsigned.txt").unwrap();
        let mut f_n = File::create("explorer-notfound.txt").unwrap();

        for (path, status) in results_to_log {
            match status {
                SignStatus::Signed => writeln!(f_s, "{}", path).ok(),
                SignStatus::Unsigned => writeln!(f_u, "{}", path).ok(),
                SignStatus::NotFound => writeln!(f_n, "{}", path).ok(),
            };
        }
        println!("{} Logs saved.", "[+]".green());
    }
}