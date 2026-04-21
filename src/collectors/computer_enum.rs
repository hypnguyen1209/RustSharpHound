use std::net::{IpAddr, SocketAddr};
use std::ptr;
use std::ffi::c_void;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use crate::types::*;
use crate::ldap::client::parse_sid;

// ── Win32 FFI Bindings (netapi32.dll) ──

#[repr(C)]
struct SESSION_INFO_10 {
    sesi10_cname: *mut u16,
    sesi10_username: *mut u16,
    sesi10_time: u32,
    sesi10_idle_time: u32,
}

#[repr(C)]
struct WKSTA_USER_INFO_1 {
    wkui1_username: *mut u16,
    wkui1_logon_domain: *mut u16,
    wkui1_oth_domains: *mut u16,
    wkui1_logon_server: *mut u16,
}

#[repr(C)]
struct LOCALGROUP_MEMBERS_INFO_2 {
    lgrmi2_sid: *mut c_void,
    lgrmi2_sidusage: u32,
    lgrmi2_domainandname: *mut u16,
}

#[link(name = "netapi32")]
extern "system" {
    fn NetSessionEnum(
        servername: *const u16,
        unc_clientname: *const u16,
        username: *const u16,
        level: u32,
        bufptr: *mut *mut c_void,
        prefmaxlen: u32,
        entriesread: *mut u32,
        totalentries: *mut u32,
        resume_handle: *mut u32,
    ) -> u32;

    fn NetWkstaUserEnum(
        servername: *const u16,
        level: u32,
        bufptr: *mut *mut c_void,
        prefmaxlen: u32,
        entriesread: *mut u32,
        totalentries: *mut u32,
        resume_handle: *mut u32,
    ) -> u32;

    fn NetLocalGroupGetMembers(
        servername: *const u16,
        localgroupname: *const u16,
        level: u32,
        bufptr: *mut *mut c_void,
        prefmaxlen: u32,
        entriesread: *mut u32,
        totalentries: *mut u32,
        resume_handle: *mut u32,
    ) -> u32;

    fn NetApiBufferFree(buffer: *mut c_void) -> u32;
}

// ── Helpers ──

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn from_wide(ptr: *const u16) -> String {
    if ptr.is_null() { return String::new(); }
    unsafe {
        let mut len = 0;
        while *ptr.add(len) != 0 { len += 1; }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

fn resolve_computer_host(computer: &ComputerObject) -> Option<String> {
    // Extract hostname from the name field (format: HOSTNAME.DOMAIN or SAMNAME$)
    let name = computer.properties.name.as_deref().unwrap_or("");
    let hostname = name.split('.').next().unwrap_or(name).trim_end_matches('$');
    if hostname.is_empty() { return None; }
    Some(hostname.to_string())
}

// ── Port Scanning ──

#[allow(dead_code)]
async fn check_port(host: &str, port: u16, timeout_ms: u64) -> bool {
    // Try to resolve hostname and connect
    let addr = format!("{}:{}", host, port);
    match tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        tokio::net::TcpStream::connect(&addr),
    ).await {
        Ok(Ok(_)) => true,
        _ => false,
    }
}

// ── NetSessionEnum ──

fn collect_sessions_sync(server: &str) -> Result<Vec<SessionEntry>, String> {
    let server_wide = to_wide(&format!("\\\\{}", server));
    let mut bufptr: *mut c_void = ptr::null_mut();
    let mut entries_read: u32 = 0;
    let mut total_entries: u32 = 0;

    let status = unsafe {
        NetSessionEnum(
            server_wide.as_ptr(),
            ptr::null(),
            ptr::null(),
            10, // level 10: cname, username, time, idle_time
            &mut bufptr,
            0xFFFFFFFF,
            &mut entries_read,
            &mut total_entries,
            ptr::null_mut(),
        )
    };

    if status != 0 && status != 234 { // 234 = ERROR_MORE_DATA
        return Err(format!("NetSessionEnum returned {}", status));
    }

    let mut sessions = Vec::new();
    if !bufptr.is_null() && entries_read > 0 {
        let ptr_val = bufptr as *const SESSION_INFO_10;
        for i in 0..entries_read as usize {
            unsafe {
                let entry = &*ptr_val.add(i);
                let username = from_wide(entry.sesi10_username);
                let cname = from_wide(entry.sesi10_cname);
                if !username.is_empty() && username != "." && !cname.is_empty() {
                    sessions.push(SessionEntry {
                        user_sid: username.to_uppercase(),
                        computer_sid: cname.to_uppercase(),
                        logon_type: Some(3), // type 3 = network session
                    });
                }
            }
        }
        unsafe { NetApiBufferFree(bufptr); }
    }

    Ok(sessions)
}

// ── NetWkstaUserEnum (Privileged Sessions) ──

fn collect_privileged_sessions_sync(server: &str) -> Result<Vec<SessionEntry>, String> {
    let server_wide = to_wide(&format!("\\\\{}", server));
    let mut bufptr: *mut c_void = ptr::null_mut();
    let mut entries_read: u32 = 0;
    let mut total_entries: u32 = 0;

    let status = unsafe {
        NetWkstaUserEnum(
            server_wide.as_ptr(),
            1, // level 1: username, logon_domain, oth_domains, logon_server
            &mut bufptr,
            0xFFFFFFFF,
            &mut entries_read,
            &mut total_entries,
            ptr::null_mut(),
        )
    };

    if status != 0 && status != 234 {
        return Err(format!("NetWkstaUserEnum returned {}", status));
    }

    let mut sessions = Vec::new();
    if !bufptr.is_null() && entries_read > 0 {
        let ptr_val = bufptr as *const WKSTA_USER_INFO_1;
        for i in 0..entries_read as usize {
            unsafe {
                let entry = &*ptr_val.add(i);
                let username = from_wide(entry.wkui1_username);
                if !username.is_empty() && username != "." {
                    sessions.push(SessionEntry {
                        user_sid: username.to_uppercase(),
                        computer_sid: server.to_uppercase(),
                        logon_type: Some(2), // type 2 = interactive
                    });
                }
            }
        }
        unsafe { NetApiBufferFree(bufptr); }
    }

    Ok(sessions)
}

// ── NetLocalGroupGetMembers ──

fn collect_local_groups_sync(server: &str, _domain: &str, _domain_sid: &str) -> Result<Vec<LocalGroupResult>, String> {
    let server_wide = to_wide(&format!("\\\\{}", server));

    let groups_to_check = vec![
        ("Administrators", "LocalAdmins"),
        ("Remote Desktop Users", "RemoteDesktopUsers"),
        ("Distributed COM Users", "DcomUsers"),
        ("Remote Management Users", "PSRemoteUsers"),
    ];

    let mut results = Vec::new();

    for (group_name, _group_type) in &groups_to_check {
        let group_wide = to_wide(group_name);
        let mut bufptr: *mut c_void = ptr::null_mut();
        let mut entries_read: u32 = 0;
        let mut total_entries: u32 = 0;

        let status = unsafe {
            NetLocalGroupGetMembers(
                server_wide.as_ptr(),
                group_wide.as_ptr(),
                2, // level 2: SID, SID usage, domain\name
                &mut bufptr,
                0xFFFFFFFF,
                &mut entries_read,
                &mut total_entries,
                ptr::null_mut(),
            )
        };

        if status != 0 {
            if status != 2221 { // 2221 = ERROR_NO_SUCH_ALIAS (group doesn't exist)
                log::debug!("NetLocalGroupGetMembers({}/{}) returned {}", server, group_name, status);
            }
            continue;
        }

        let mut members = Vec::new();
        if !bufptr.is_null() && entries_read > 0 {
            let ptr_val = bufptr as *const LOCALGROUP_MEMBERS_INFO_2;
            for i in 0..entries_read as usize {
                unsafe {
                    let entry = &*ptr_val.add(i);
                    let domain_and_name = from_wide(entry.lgrmi2_domainandname);

                    // Try to get SID from the pointer
                    let sid_str = if !entry.lgrmi2_sid.is_null() {
                        parse_sid(std::slice::from_raw_parts(
                            entry.lgrmi2_sid as *const u8,
                            68, // Max SID size
                        ))
                    } else {
                        String::new()
                    };

                    let (obj_id, obj_type) = if !sid_str.is_empty() {
                        (sid_str, "Unknown".to_string())
                    } else {
                        (domain_and_name.to_uppercase(), "Unknown".to_string())
                    };

                    if !obj_id.is_empty() {
                        members.push(TypedPrincipal {
                            object_identifier: obj_id,
                            object_type: obj_type,
                        });
                    }
                }
            }
            unsafe { NetApiBufferFree(bufptr); }
        }

        if !members.is_empty() {
            results.push(LocalGroupResult {
                object_identifier: format!("{}:{}", server.to_uppercase(), group_name.to_uppercase()),
                name: group_name.to_string(),
                results: members,
                local_names: Vec::new(),
                collected: true,
                failure_reason: None,
            });
        }
    }

    Ok(results)
}

// ── Main Entry Point ──

pub struct ComputerEnumerator;

impl ComputerEnumerator {
    /// Enumerate computers: port scan, sessions, local groups
    pub async fn enumerate(
        computers: &mut [ComputerObject],
        methods: CollectionMethod,
        args: &crate::cli::Args,
    ) {
        let do_sessions = methods.contains(CollectionMethod::Session)
            || methods.contains(CollectionMethod::LoggedOn);
        let do_local_admin = methods.contains(CollectionMethod::LocalAdmin);
        let let_rdp = methods.contains(CollectionMethod::RDP);
        let do_dcom = methods.contains(CollectionMethod::DCOM);
        let do_psremote = methods.contains(CollectionMethod::PSRemote);
        let do_local_groups = do_local_admin || let_rdp || do_dcom || do_psremote;

        if !do_sessions && !do_local_groups {
            return;
        }

        let total = computers.len();
        let port_timeout = args.port_check_timeout;
        let threads = args.threads.min(100);

        println!("[*] Enumerating {} computers ({} threads)...", total, threads);
        println!("[*] Port scan timeout: {}ms", port_timeout);

        // Use semaphore for concurrency control
        let semaphore = Arc::new(tokio::sync::Semaphore::new(threads));
        let completed = Arc::new(AtomicU32::new(0));
        let mut handles = Vec::new();

        for (idx, computer) in computers.iter().enumerate() {
            let host = match resolve_computer_host(computer) {
                Some(h) => h,
                None => continue,
            };

            let domain_sid = computer.properties.domain_sid.clone().unwrap_or_default();
            let domain = computer.properties.domain.clone().unwrap_or_default();
            let computer_sid = computer.object_identifier.clone();
            let is_dc = computer.is_dc.unwrap_or(false);
            let skip_dcs = args.exclude_dcs;
            let port_timeout_val = port_timeout;
            let do_sessions_val = do_sessions;
            let do_local_groups_val = do_local_groups;

            let permit = semaphore.clone().acquire_owned().await.unwrap();

            let handle = tokio::task::spawn_blocking(move || {
                let result = enumerate_computer_sync(
                    &host, &domain, &domain_sid, &computer_sid,
                    is_dc, skip_dcs, port_timeout_val,
                    do_sessions_val, do_local_groups_val,
                );
                (idx, result)
            });

            handles.push((handle, permit));
        }

        // Collect results with progress
        let mut success_count = 0u32;
        let mut fail_count = 0u32;
        let total_handles = handles.len();

        for handle in handles.into_iter() {
            match handle.0.await {
                Ok((idx, result)) => {
                    match result {
                        Some(comp_result) => {
                            let computer = &mut computers[idx];
                            computer.status = Some(comp_result.status);
                            computer.sessions = comp_result.sessions;
                            computer.privileged_sessions = comp_result.privileged_sessions;
                            computer.local_groups = comp_result.local_groups;
                            success_count += 1;
                        }
                        None => {
                            computers[idx].status = Some("Unreachable".to_string());
                            fail_count += 1;
                        }
                    }
                }
                Err(e) => {
                    log::debug!("Task error: {}", e);
                    fail_count += 1;
                }
            }

            let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
            if done % 200 == 0 || done == total_handles as u32 {
                print!("\r    [{}/{}] done ({} reached, {} unreachable)", done, total_handles, success_count, fail_count);
                std::io::Write::flush(&mut std::io::stdout()).ok();
            }
        }

        println!();

        println!("[+] Computer enumeration complete: {} reached, {} unreachable", success_count, fail_count);
    }
}

struct ComputerEnumResult {
    status: String,
    sessions: Option<SessionResult>,
    privileged_sessions: Option<SessionResult>,
    local_groups: Option<Vec<LocalGroupResult>>,
}

fn enumerate_computer_sync(
    host: &str,
    domain: &str,
    domain_sid: &str,
    _computer_sid: &str,
    is_dc: bool,
    skip_dcs: bool,
    port_timeout: u64,
    do_sessions: bool,
    do_local_groups: bool,
) -> Option<ComputerEnumResult> {
    // Skip DCs if configured
    if skip_dcs && is_dc {
        return Some(ComputerEnumResult {
            status: "SkippedDC".to_string(),
            sessions: None,
            privileged_sessions: None,
            local_groups: None,
        });
    }

    // Port scan — use TcpStream::connect with string address (resolves hostnames via DNS)
    let addr = format!("{}:445", host);
    let port_open = match std::net::TcpStream::connect_timeout(
        &addr.parse::<SocketAddr>().or_else(|_| {
            // If direct parse fails (hostname), use to_socket_addrs for DNS resolution
            std::net::ToSocketAddrs::to_socket_addrs(&addr)
                .ok()
                .and_then(|mut addrs| addrs.next())
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "cannot resolve"))
        }).unwrap_or_else(|_| SocketAddr::new(IpAddr::from([0, 0, 0, 1]), 445)),
        Duration::from_millis(port_timeout),
    ) {
        Ok(_) => true,
        Err(_) => false,
    };

    if !port_open {
        return None;
    }

    let mut result = ComputerEnumResult {
        status: "Success".to_string(),
        sessions: None,
        privileged_sessions: None,
        local_groups: None,
    };

    // Session enumeration (NetSessionEnum)
    if do_sessions {
        match collect_sessions_sync(host) {
            Ok(sessions) => {
                result.sessions = Some(SessionResult {
                    results: sessions,
                    collected: true,
                    failure_reason: None,
                });
            }
            Err(e) => {
                result.sessions = Some(SessionResult {
                    results: Vec::new(),
                    collected: false,
                    failure_reason: Some(e),
                });
            }
        }
    }

    // Privileged sessions (NetWkstaUserEnum)
    if do_sessions {
        match collect_privileged_sessions_sync(host) {
            Ok(sessions) => {
                result.privileged_sessions = Some(SessionResult {
                    results: sessions,
                    collected: true,
                    failure_reason: None,
                });
            }
            Err(e) => {
                result.privileged_sessions = Some(SessionResult {
                    results: Vec::new(),
                    collected: false,
                    failure_reason: Some(e),
                });
            }
        }
    }

    // Local group enumeration
    if do_local_groups {
        match collect_local_groups_sync(host, domain, domain_sid) {
            Ok(groups) => {
                if !groups.is_empty() {
                    result.local_groups = Some(groups);
                }
            }
            Err(e) => {
                log::debug!("Local group enum failed for {}: {}", host, e);
            }
        }
    }

    Some(result)
}
