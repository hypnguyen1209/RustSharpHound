use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::types::*;

// ── JSON sanitization for LDAP data ──

/// Sanitize JSON bytes: replace invalid unicode code points and lone surrogates
/// in \uXXXX escapes with the replacement character �
fn sanitize_json_bytes(bytes: &[u8]) -> Vec<u8> {
    let input = String::from_utf8_lossy(bytes);
    let mut result = Vec::with_capacity(bytes.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        if chars[i] == '\\' && i + 5 < chars.len() && chars[i + 1] == 'u' {
            let hex: String = chars[i + 2..i + 6].iter().collect();
            if let Ok(code) = u32::from_str_radix(&hex, 16) {
                // Check for lone surrogates (D800-DFFF) and other invalid code points
                if (0xD800..=0xDFFF).contains(&code) || code > 0x10FFFF || code == 0xFFFE || code == 0xFFFF {
                    // Replace with FFFD
                    result.extend_from_slice(b"\\uFFFD");
                    i += 6;
                    continue;
                }
            }
            // Valid \uXXXX — copy as-is
            for j in 0..6 {
                result.push(chars[i + j] as u8);
            }
            i += 6;
        } else {
            let mut buf = [0u8; 4];
            let s = chars[i].encode_utf8(&mut buf);
            result.extend_from_slice(s.as_bytes());
            i += 1;
        }
    }

    result
}

// ── JSON file loading ──

#[derive(Debug, Serialize, Deserialize)]
struct BHFile<T: Serialize> {
    data: Vec<T>,
    meta: BHMeta,
}

#[derive(Debug, Serialize, Deserialize)]
struct BHMeta {
    #[allow(dead_code)]
    methods: u32,
    #[serde(rename = "type")]
    #[allow(dead_code)]
    data_type: String,
    count: usize,
    #[allow(dead_code)]
    version: u32,
}

/// Pre-built query result row
#[derive(Debug, Serialize)]
pub struct QueryRow {
    pub r#type: String,
    pub name: String,
    pub sid: String,
    pub detail: String,
}

/// Query definition
pub struct PrebuiltQuery {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub description: &'static str,
}

/// All loaded data from JSON files
pub struct QueryData {
    pub users: Vec<UserObject>,
    pub groups: Vec<GroupObject>,
    pub computers: Vec<ComputerObject>,
    pub domains: Vec<DomainObject>,
    pub gpos: Vec<GPOObject>,
    pub ous: Vec<OUObject>,
    pub containers: Vec<ContainerObject>,
    pub cert_templates: Vec<CertTemplateObject>,
    pub enterprise_cas: Vec<EnterpriseCAObject>,
    pub root_cas: Vec<RootCAObject>,
}

impl QueryData {
    /// Load all BloodHound JSON files from a directory, ZIP file, or auto-detect
    pub fn load_from_dir(input: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        // Auto-detect: if input is a .zip file, extract to temp dir first
        if input.is_file() && input.extension().map(|e| e == "zip").unwrap_or(false) {
            println!("[*] Detected ZIP file, extracting...");
            let temp_dir = input.with_extension("extracted");
            if temp_dir.exists() {
                fs::remove_dir_all(&temp_dir)?;
            }
            fs::create_dir_all(&temp_dir)?;

            let zip_file = fs::File::open(input)?;
            let mut archive = zip::ZipArchive::new(zip_file)?;
            for i in 0..archive.len() {
                let mut file = archive.by_index(i)?;
                let out_path = temp_dir.join(file.name());
                if file.is_file() {
                    if let Some(parent) = out_path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let mut out = fs::File::create(&out_path)?;
                    std::io::copy(&mut file, &mut out)?;
                }
            }
            println!("[+] Extracted {} files to {}", archive.len(), temp_dir.display());
            return Self::load_from_dir(&temp_dir);
        }

        let mut data = QueryData {
            users: Vec::new(),
            groups: Vec::new(),
            computers: Vec::new(),
            domains: Vec::new(),
            gpos: Vec::new(),
            ous: Vec::new(),
            containers: Vec::new(),
            cert_templates: Vec::new(),
            enterprise_cas: Vec::new(),
            root_cas: Vec::new(),
        };

        if !input.is_dir() {
            return Err(format!("Path not found: {}", input.display()).into());
        }

        for entry in fs::read_dir(input)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().map(|e| e == "json").unwrap_or(false) {
                if let Err(e) = data.load_file(&path) {
                    eprintln!("  [-] Error loading {}: {}", path.display(), e);
                }
            }
        }

        Ok(data)
    }

    fn load_file(&mut self, path: &Path) -> Result<(), Box<dyn std::error::Error>> {
        let bytes = fs::read(path)?;
        let fname = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();

        // Try parsing directly, fall back to sanitized bytes
        let clean = sanitize_json_bytes(&bytes);

        let mut try_parse = |b: &[u8]| -> Result<(), Box<dyn std::error::Error>> {
            if fname.contains("user") && !fname.contains("computer") {
                let file: BHFile<UserObject> = serde_json::from_slice(b)?;
                self.users = file.data;
            } else if fname.contains("computer") {
                let file: BHFile<ComputerObject> = serde_json::from_slice(b)?;
                self.computers = file.data;
            } else if fname.contains("group") {
                let file: BHFile<GroupObject> = serde_json::from_slice(b)?;
                self.groups = file.data;
            } else if fname.contains("domain") && !fname.contains("container") {
                let file: BHFile<DomainObject> = serde_json::from_slice(b)?;
                self.domains = file.data;
            } else if fname.contains("gpo") {
                let file: BHFile<GPOObject> = serde_json::from_slice(b)?;
                self.gpos = file.data;
            } else if fname.contains("ou") {
                let file: BHFile<OUObject> = serde_json::from_slice(b)?;
                self.ous = file.data;
            } else if fname.contains("container") {
                let file: BHFile<ContainerObject> = serde_json::from_slice(b)?;
                self.containers = file.data;
            } else if fname.contains("cert_template") {
                let file: BHFile<CertTemplateObject> = serde_json::from_slice(b)?;
                self.cert_templates = file.data;
            } else if fname.contains("enterprise_ca") || fname.contains("enterpriseca") {
                let file: BHFile<EnterpriseCAObject> = serde_json::from_slice(b)?;
                self.enterprise_cas = file.data;
            } else if fname.contains("root_ca") || fname.contains("rootca") {
                let file: BHFile<RootCAObject> = serde_json::from_slice(b)?;
                self.root_cas = file.data;
            }
            Ok(())
        };

        // Try raw bytes first, then sanitized
        if let Ok(()) = try_parse(&bytes) {
            return Ok(());
        }
        try_parse(&clean)
    }

    /// Build from in-memory CollectionResult (after collection, before write)
    pub fn from_result(result: &crate::collectors::CollectionResult) -> Self {
        QueryData {
            users: result.users.clone(),
            groups: result.groups.clone(),
            computers: result.computers.clone(),
            domains: result.domains.clone(),
            gpos: result.gpos.clone(),
            ous: result.ous.clone(),
            containers: result.containers.clone(),
            cert_templates: result.cert_templates.clone(),
            enterprise_cas: result.enterprise_cas.clone(),
            root_cas: result.root_cas.clone(),
        }
    }
}

// ── Query definitions ──

pub fn list_queries() -> Vec<PrebuiltQuery> {
    vec![
        PrebuiltQuery { id: "domain-admins", name: "Find all Domain Admins", category: "Domain Information", description: "List all members of Domain Admins group (recursive)" },
        PrebuiltQuery { id: "domain-trusts", name: "Map Domain Trusts", category: "Domain Information", description: "List all domain trust relationships" },
        PrebuiltQuery { id: "unsupported-os", name: "Find Computers with Unsupported OS", category: "Domain Information", description: "Computers running unsupported OS (2000/2003/2008/XP/Vista/7/ME)" },
        PrebuiltQuery { id: "dcsync", name: "Find Principals with DCSync Rights", category: "Dangerous Privileges", description: "Users/computers with DS-Replication-Get-Changes or Get-Changes-All on domains" },
        PrebuiltQuery { id: "unconstrained-delegation", name: "Find Unconstrained Delegation", category: "Dangerous Privileges", description: "Computers/users with unconstrained delegation enabled" },
        PrebuiltQuery { id: "kerberoastable", name: "List all Kerberoastable Accounts", category: "Kerberos Interaction", description: "Users with SPNs (Kerberoastable)" },
        PrebuiltQuery { id: "asrep-roastable", name: "Find AS-REP Roastable Users", category: "Kerberos Interaction", description: "Users with DONT_REQ_PREAUTH enabled" },
        PrebuiltQuery { id: "admin-count", name: "Find AdminSDHolder Protected Objects", category: "Dangerous Privileges", description: "Users/groups/computers with adminCount=1 (AdminSDHolder protected)" },
        PrebuiltQuery { id: "high-value", name: "Find High Value Targets", category: "Domain Information", description: "All objects marked as high value" },
        PrebuiltQuery { id: "disabled-accounts", name: "Find Disabled Accounts", category: "Domain Information", description: "Users and computers that are disabled" },
        PrebuiltQuery { id: "password-not-required", name: "Find Password Not Required", category: "Dangerous Privileges", description: "Accounts where PASSWORD_NOT_REQUIRED is set" },
        PrebuiltQuery { id: "password-never-expires", name: "Find Password Never Expires", category: "Dangerous Privileges", description: "Users where DONT_EXPIRE_PASSWORD is set" },
        PrebuiltQuery { id: "laps", name: "Find LAPS Status", category: "Domain Information", description: "Computers with/without LAPS" },
        PrebuiltQuery { id: "domain-admin-logons", name: "Find Domain Admin Logons to Non-DCs", category: "Dangerous Privileges", description: "Sessions where DA logged into non-DC computers" },
        PrebuiltQuery { id: "local-admins", name: "Find Local Admin Access", category: "Dangerous Privileges", description: "Computers where collected local admin data shows access" },
        PrebuiltQuery { id: "sessions", name: "Find Active Sessions", category: "Domain Information", description: "All collected session data (who is logged on where)" },
        PrebuiltQuery { id: "generic-all", name: "Find GenericAll ACEs", category: "Dangerous Privileges", description: "Objects where someone has GenericAll (full control)" },
        PrebuiltQuery { id: "foreign-group-members", name: "Find Foreign Group Membership", category: "Dangerous Privileges", description: "Users/groups that are members of groups in different domains" },
        PrebuiltQuery { id: "cert-templates", name: "Find Vulnerable Certificate Templates", category: "ADCS", description: "Certificate templates with dangerous settings (authentication enabled, manager approval not required, enrollee supplies subject)" },
        PrebuiltQuery { id: "delegated", name: "Find Constrained Delegation", category: "Dangerous Privileges", description: "Users/computers configured for constrained delegation" },
        // ── Advanced Attack Path Queries ──
        PrebuiltQuery { id: "large-groups-outbound", name: "Large Default Groups with Outbound Control", category: "Attack Paths", description: "Large built-in groups (Domain Users, Everyone, etc.) that have ACEs granting control over other objects" },
        PrebuiltQuery { id: "paths-to-high-value", name: "Shortest Paths from Domain Users to High Value Targets", category: "Attack Paths", description: "BFS graph traversal from Domain Users to any Tier Zero / High Value target via ACEs, group membership, and sessions" },
        PrebuiltQuery { id: "excessive-control", name: "Non-Tier Zero Objects with Excessive Control", category: "Attack Paths", description: "Objects that are NOT high value but have dangerous ACEs (GenericAll, WriteDacl, WriteOwner, etc.) over many targets" },
        PrebuiltQuery { id: "control-adminsdholder", name: "Non-Tier Zero Principals Controlling AdminSDHolder", category: "Attack Paths", description: "Non-high-value principals with dangerous ACEs on AdminSDHolder or adminCount=1 objects" },
        // ── Extended Queries ──
        PrebuiltQuery { id: "owned-edges", name: "Find All Edges Owned Users Have on Computers", category: "Attack Paths", description: "ACEs and local admin/session edges from high-value/DA users to computers" },
        PrebuiltQuery { id: "kerberoastable-users", name: "Find All Kerberoastable Users", category: "Kerberos Interaction", description: "All users with SPNs — alias for kerberoastable (detailed output)" },
        PrebuiltQuery { id: "computers-ucd", name: "Find All Computers with Unconstrained Delegation", category: "Dangerous Privileges", description: "Computers where unconstrained delegation is enabled (Kerberos ticket theft risk)" },
        PrebuiltQuery { id: "paths-da-from-computers", name: "Shortest Paths to Domain Admins from Computers", category: "Attack Paths", description: "BFS from each computer to Domain Admins group via ACEs, membership, sessions" },
        PrebuiltQuery { id: "paths-da-from-nonprivileged", name: "Shortest Paths to DA from Non-Privileged Groups", category: "Attack Paths", description: "BFS from groups where adminCount=false to Domain Admins group" },
        PrebuiltQuery { id: "groups-local-admin", name: "Find Groups with Local Admin Rights", category: "Dangerous Privileges", description: "Groups found in local Administrators groups on computers" },
        PrebuiltQuery { id: "users-local-admin", name: "Find Users with Local Admin Rights", category: "Dangerous Privileges", description: "Users found in local Administrators groups on computers" },
        PrebuiltQuery { id: "groups-reset-password", name: "Find Groups That Can Reset Passwords", category: "Dangerous Privileges", description: "Groups with ForceChangePassword or User-Change-Password ACEs on users" },
    ]
}

// ── Query execution ──

pub fn run_query(query_id: &str, data: &QueryData) -> Vec<QueryRow> {
    match query_id {
        "domain-admins" => query_domain_admins(data),
        "domain-trusts" => query_domain_trusts(data),
        "unsupported-os" => query_unsupported_os(data),
        "dcsync" => query_dcsync(data),
        "unconstrained-delegation" => query_unconstrained_delegation(data),
        "kerberoastable" => query_kerberoastable(data),
        "asrep-roastable" => query_asrep_roastable(data),
        "admin-count" => query_admin_count(data),
        "high-value" => query_high_value(data),
        "disabled-accounts" => query_disabled_accounts(data),
        "password-not-required" => query_password_not_required(data),
        "password-never-expires" => query_password_never_expires(data),
        "laps" => query_laps(data),
        "domain-admin-logons" => query_da_logons(data),
        "local-admins" => query_local_admins(data),
        "sessions" => query_sessions(data),
        "generic-all" => query_generic_all(data),
        "foreign-group-members" => query_foreign_group_members(data),
        "cert-templates" => query_vulnerable_cert_templates(data),
        "delegated" => query_constrained_delegation(data),
        "large-groups-outbound" => query_large_groups_outbound(data),
        "paths-to-high-value" => query_paths_to_high_value(data),
        "excessive-control" => query_excessive_control(data),
        "control-adminsdholder" => query_control_adminsdholder(data),
        "owned-edges" => query_owned_edges(data),
        "kerberoastable-users" => query_kerberoastable_detailed(data),
        "computers-ucd" => query_computers_unconstrained(data),
        "paths-da-from-computers" => query_paths_da_from_computers(data),
        "paths-da-from-nonprivileged" => query_paths_da_from_nonprivileged(data),
        "groups-local-admin" => query_groups_local_admin(data),
        "users-local-admin" => query_users_local_admin(data),
        "groups-reset-password" => query_groups_reset_password(data),
        _ => {
            eprintln!("  [-] Unknown query: {}", query_id);
            Vec::new()
        }
    }
}

// ── Helper: resolve group membership recursively ──

/// Build a map from group SID → set of direct member SIDs
fn build_group_membership(data: &QueryData) -> HashMap<String, HashSet<String>> {
    let mut map: HashMap<String, HashSet<String>> = HashMap::new();
    for g in &data.groups {
        let members: HashSet<String> = g.members
            .as_ref()
            .map(|m| m.iter().map(|p| p.object_identifier.clone()).collect())
            .unwrap_or_default();
        map.insert(g.object_identifier.clone(), members);
    }
    map
}

/// Recursively resolve all members of a group (including nested groups)
fn resolve_all_members(group_sid: &str, membership: &HashMap<String, HashSet<String>>) -> HashSet<String> {
    let mut result = HashSet::new();
    let mut stack = vec![group_sid.to_string()];

    while let Some(sid) = stack.pop() {
        if let Some(members) = membership.get(&sid) {
            for m in members {
                if result.insert(m.clone()) {
                    // If this member is itself a group, recurse
                    if membership.contains_key(m) {
                        stack.push(m.clone());
                    }
                }
            }
        }
    }

    result
}

/// Find a group by SID suffix (e.g., "-512" for Domain Admins)
fn find_group_by_sid_suffix<'a>(data: &'a QueryData, suffix: &str) -> Vec<&'a GroupObject> {
    data.groups.iter()
        .filter(|g| g.object_identifier.ends_with(suffix))
        .collect()
}

/// Find a group member's display name by SID
fn sid_to_name(data: &QueryData, sid: &str) -> String {
    for u in &data.users {
        if u.object_identifier == sid {
            return u.properties.name.clone().unwrap_or_default();
        }
    }
    for g in &data.groups {
        if g.object_identifier == sid {
            return g.properties.name.clone().unwrap_or_default();
        }
    }
    for c in &data.computers {
        if c.object_identifier == sid {
            return c.properties.name.clone().unwrap_or_default();
        }
    }
    sid.to_string()
}

fn sid_to_type(data: &QueryData, sid: &str) -> String {
    for u in &data.users {
        if u.object_identifier == sid { return "User".to_string(); }
    }
    for g in &data.groups {
        if g.object_identifier == sid { return "Group".to_string(); }
    }
    for c in &data.computers {
        if c.object_identifier == sid { return "Computer".to_string(); }
    }
    "Unknown".to_string()
}

// ── Individual query implementations ──

fn query_domain_admins(data: &QueryData) -> Vec<QueryRow> {
    let membership = build_group_membership(data);
    let da_groups = find_group_by_sid_suffix(data, "-512");

    let mut rows = Vec::new();
    let mut seen = HashSet::new();

    for da_group in &da_groups {
        let members = resolve_all_members(&da_group.object_identifier, &membership);
        for sid in &members {
            if seen.insert(sid.clone()) {
                rows.push(QueryRow {
                    r#type: sid_to_type(data, sid),
                    name: sid_to_name(data, sid),
                    sid: sid.clone(),
                    detail: format!("Member of: {}", da_group.properties.name.as_deref().unwrap_or("?")),
                });
            }
        }
    }

    rows
}

fn query_domain_trusts(data: &QueryData) -> Vec<QueryRow> {
    let mut rows = Vec::new();
    for d in &data.domains {
        if let Some(trusts) = &d.trusts {
            for t in trusts {
                rows.push(QueryRow {
                    r#type: "Trust".to_string(),
                    name: t.target_domain_name.clone(),
                    sid: t.target_domain_sid.clone(),
                    detail: format!("Direction: {} | Type: {} | Transitive: {} | SID Filtering: {}",
                        t.trust_direction, t.trust_type, t.is_transitive, t.sid_filtering_enabled),
                });
            }
        }
    }
    rows
}

fn query_unsupported_os(data: &QueryData) -> Vec<QueryRow> {
    let patterns = ["2000", "2003", "2008", "xp", "vista", "windows 7", "me"];
    let mut rows = Vec::new();

    for c in &data.computers {
        if let Some(os) = &c.properties.operating_system {
            let os_lower = os.to_lowercase();
            if patterns.iter().any(|p| os_lower.contains(p)) {
                rows.push(QueryRow {
                    r#type: "Computer".to_string(),
                    name: c.properties.name.clone().unwrap_or_default(),
                    sid: c.object_identifier.clone(),
                    detail: format!("OS: {}", os),
                });
            }
        }
    }
    rows
}

fn query_dcsync(data: &QueryData) -> Vec<QueryRow> {
    let repl_guids = [
        "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", // DS-Replication-Get-Changes
        "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", // DS-Replication-Get-Changes-All
    ];

    let mut rows = Vec::new();
    for d in &data.domains {
        if let Some(aces) = &d.aces {
            for ace in aces {
                if repl_guids.iter().any(|g| ace.right_name.to_lowercase().contains(g)) ||
                   ace.right_name.to_lowercase().contains("getchanges") ||
                   ace.right_name.to_lowercase().contains("replication") ||
                   ace.right_name == "ExtendedRight" && repl_guids.iter().any(|g| ace.right_name.contains(g)) {
                    rows.push(QueryRow {
                        r#type: ace.principal_type.clone(),
                        name: sid_to_name(data, &ace.principal_sid),
                        sid: ace.principal_sid.clone(),
                        detail: format!("DCSync right on: {} | Right: {} | Inherited: {}",
                            d.properties.name.as_deref().unwrap_or("?"), ace.right_name, ace.is_inherited),
                    });
                }
            }
        }
    }
    rows
}

fn query_unconstrained_delegation(data: &QueryData) -> Vec<QueryRow> {
    let mut rows = Vec::new();

    for u in &data.users {
        if u.properties.unconstrained_delegation.unwrap_or(false) {
            rows.push(QueryRow {
                r#type: "User".to_string(),
                name: u.properties.name.clone().unwrap_or_default(),
                sid: u.object_identifier.clone(),
                detail: "Unconstrained Delegation enabled".to_string(),
            });
        }
    }

    for c in &data.computers {
        if c.properties.unconstrained_delegation.unwrap_or(false) {
            rows.push(QueryRow {
                r#type: "Computer".to_string(),
                name: c.properties.name.clone().unwrap_or_default(),
                sid: c.object_identifier.clone(),
                detail: format!("Unconstrained Delegation | OS: {}",
                    c.properties.operating_system.as_deref().unwrap_or("?")),
            });
        }
    }
    rows
}

fn query_kerberoastable(data: &QueryData) -> Vec<QueryRow> {
    let mut rows = Vec::new();
    for u in &data.users {
        if u.properties.has_spn.unwrap_or(false) {
            let spns = u.properties.service_principal_names.as_ref()
                .map(|s| s.join(", "))
                .unwrap_or_default();
            rows.push(QueryRow {
                r#type: "User".to_string(),
                name: u.properties.name.clone().unwrap_or_default(),
                sid: u.object_identifier.clone(),
                detail: format!("SPNs: {} | Enabled: {}",
                    spns,
                    u.properties.enabled.unwrap_or(true)),
            });
        }
    }
    rows
}

fn query_asrep_roastable(data: &QueryData) -> Vec<QueryRow> {
    let mut rows = Vec::new();
    for u in &data.users {
        if u.properties.dont_req_preauth.unwrap_or(false) {
            rows.push(QueryRow {
                r#type: "User".to_string(),
                name: u.properties.name.clone().unwrap_or_default(),
                sid: u.object_identifier.clone(),
                detail: "Does not require Kerberos pre-authentication".to_string(),
            });
        }
    }
    rows
}

fn query_admin_count(data: &QueryData) -> Vec<QueryRow> {
    let mut rows = Vec::new();

    for u in &data.users {
        if u.properties.admin_count.unwrap_or(false) {
            rows.push(QueryRow {
                r#type: "User".to_string(),
                name: u.properties.name.clone().unwrap_or_default(),
                sid: u.object_identifier.clone(),
                detail: "AdminSDHolder protected (adminCount=1)".to_string(),
            });
        }
    }

    for g in &data.groups {
        if g.properties.admin_count.unwrap_or(false) {
            rows.push(QueryRow {
                r#type: "Group".to_string(),
                name: g.properties.name.clone().unwrap_or_default(),
                sid: g.object_identifier.clone(),
                detail: "AdminSDHolder protected (adminCount=1)".to_string(),
            });
        }
    }

    for c in &data.computers {
        if c.properties.admin_sdholder_protected.unwrap_or(false) {
            rows.push(QueryRow {
                r#type: "Computer".to_string(),
                name: c.properties.name.clone().unwrap_or_default(),
                sid: c.object_identifier.clone(),
                detail: "AdminSDHolder protected".to_string(),
            });
        }
    }

    rows
}

fn query_high_value(data: &QueryData) -> Vec<QueryRow> {
    let mut rows = Vec::new();

    for u in &data.users {
        if u.properties.high_value.unwrap_or(false) {
            rows.push(QueryRow {
                r#type: "User".to_string(),
                name: u.properties.name.clone().unwrap_or_default(),
                sid: u.object_identifier.clone(),
                detail: "High Value Target".to_string(),
            });
        }
    }
    for g in &data.groups {
        if g.properties.high_value.unwrap_or(false) {
            rows.push(QueryRow {
                r#type: "Group".to_string(),
                name: g.properties.name.clone().unwrap_or_default(),
                sid: g.object_identifier.clone(),
                detail: "High Value Target".to_string(),
            });
        }
    }
    for c in &data.computers {
        if c.properties.high_value.unwrap_or(false) {
            rows.push(QueryRow {
                r#type: "Computer".to_string(),
                name: c.properties.name.clone().unwrap_or_default(),
                sid: c.object_identifier.clone(),
                detail: "High Value Target".to_string(),
            });
        }
    }

    rows
}

fn query_disabled_accounts(data: &QueryData) -> Vec<QueryRow> {
    let mut rows = Vec::new();

    for u in &data.users {
        if !u.properties.enabled.unwrap_or(true) {
            rows.push(QueryRow {
                r#type: "User".to_string(),
                name: u.properties.name.clone().unwrap_or_default(),
                sid: u.object_identifier.clone(),
                detail: "Disabled account".to_string(),
            });
        }
    }

    for c in &data.computers {
        if !c.properties.enabled.unwrap_or(true) {
            rows.push(QueryRow {
                r#type: "Computer".to_string(),
                name: c.properties.name.clone().unwrap_or_default(),
                sid: c.object_identifier.clone(),
                detail: format!("Disabled | OS: {}", c.properties.operating_system.as_deref().unwrap_or("?")),
            });
        }
    }

    rows
}

fn query_password_not_required(data: &QueryData) -> Vec<QueryRow> {
    let mut rows = Vec::new();
    for u in &data.users {
        if u.properties.password_not_reqd.unwrap_or(false) {
            rows.push(QueryRow {
                r#type: "User".to_string(),
                name: u.properties.name.clone().unwrap_or_default(),
                sid: u.object_identifier.clone(),
                detail: "PASSWORD_NOT_REQUIRED flag set".to_string(),
            });
        }
    }
    rows
}

fn query_password_never_expires(data: &QueryData) -> Vec<QueryRow> {
    let mut rows = Vec::new();
    for u in &data.users {
        if u.properties.pwd_never_expires.unwrap_or(false) {
            rows.push(QueryRow {
                r#type: "User".to_string(),
                name: u.properties.name.clone().unwrap_or_default(),
                sid: u.object_identifier.clone(),
                detail: "DONT_EXPIRE_PASSWORD flag set".to_string(),
            });
        }
    }
    rows
}

fn query_laps(data: &QueryData) -> Vec<QueryRow> {
    let mut rows = Vec::new();
    for c in &data.computers {
        let has_laps = c.properties.has_laps.unwrap_or(false);
        rows.push(QueryRow {
            r#type: "Computer".to_string(),
            name: c.properties.name.clone().unwrap_or_default(),
            sid: c.object_identifier.clone(),
            detail: format!("LAPS: {} | OS: {}",
                if has_laps { "YES" } else { "NO" },
                c.properties.operating_system.as_deref().unwrap_or("?")),
        });
    }
    rows
}

fn query_da_logons(data: &QueryData) -> Vec<QueryRow> {
    let membership = build_group_membership(data);

    // Find DA group members
    let da_groups = find_group_by_sid_suffix(data, "-512");
    let mut da_sids = HashSet::new();
    for g in &da_groups {
        let members = resolve_all_members(&g.object_identifier, &membership);
        da_sids.extend(members);
    }

    // Find DC SIDs (members of Domain Controllers group, SID suffix -516)
    let dc_groups = find_group_by_sid_suffix(data, "-516");
    let mut dc_sids = HashSet::new();
    for g in &dc_groups {
        dc_sids.insert(g.object_identifier.clone());
        let members = resolve_all_members(&g.object_identifier, &membership);
        dc_sids.extend(members);
    }

    let mut rows = Vec::new();

    for c in &data.computers {
        if dc_sids.contains(&c.object_identifier) {
            continue;
        }

        let comp_name = c.properties.name.as_deref().unwrap_or("?").to_string();

        for sr in [&c.sessions, &c.privileged_sessions, &c.registry_sessions].iter() {
            if let Some(sr) = sr {
                if sr.collected {
                    for s in &sr.results {
                        if da_sids.contains(&s.user_sid) {
                            rows.push(QueryRow {
                                r#type: "Session".to_string(),
                                name: sid_to_name(data, &s.user_sid),
                                sid: s.user_sid.clone(),
                                detail: format!("DA logged on to: {} (non-DC)", comp_name),
                            });
                        }
                    }
                }
            }
        }
    }

    rows
}

fn query_local_admins(data: &QueryData) -> Vec<QueryRow> {
    let mut rows = Vec::new();
    for c in &data.computers {
        if let Some(lgs) = &c.local_groups {
            for lg in lgs {
                if lg.name.to_uppercase().contains("ADMINISTRATORS") || lg.name.to_uppercase().contains("ADMIN") {
                    for member in &lg.results {
                        rows.push(QueryRow {
                            r#type: member.object_type.clone(),
                            name: sid_to_name(data, &member.object_identifier),
                            sid: member.object_identifier.clone(),
                            detail: format!("Local Admin on: {}", c.properties.name.as_deref().unwrap_or("?")),
                        });
                    }
                }
            }
        }
    }
    rows
}

fn query_sessions(data: &QueryData) -> Vec<QueryRow> {
    let mut rows = Vec::new();
    for c in &data.computers {
        let comp_name = c.properties.name.as_deref().unwrap_or("?").to_string();
        let sources: Vec<(&Option<SessionResult>, &str)> = vec![
            (&c.sessions, "NetSessionEnum"),
            (&c.privileged_sessions, "Privileged"),
            (&c.registry_sessions, "Registry"),
        ];
        for (sr, src) in sources {
            if let Some(sr) = sr {
                if sr.collected {
                    for s in &sr.results {
                        rows.push(QueryRow {
                            r#type: "Session".to_string(),
                            name: sid_to_name(data, &s.user_sid),
                            sid: s.user_sid.clone(),
                            detail: format!("{} logged on to {} [{}]",
                                sid_to_name(data, &s.user_sid),
                                comp_name, src),
                        });
                    }
                }
            }
        }
    }
    rows
}

fn query_generic_all(data: &QueryData) -> Vec<QueryRow> {
    let mut rows = Vec::new();

    let collect_aces = |aces: &Option<Vec<ACE>>, target_name: &str, target_type: &str| -> Vec<QueryRow> {
        let mut r = Vec::new();
        if let Some(aces) = aces {
            for ace in aces {
                let right_lower = ace.right_name.to_lowercase();
                if right_lower.contains("genericall") || right_lower.contains("generic all") || right_lower == "genericall" {
                    r.push(QueryRow {
                        r#type: ace.principal_type.clone(),
                        name: sid_to_name(data, &ace.principal_sid),
                        sid: ace.principal_sid.clone(),
                        detail: format!("GenericAll on {} ({}) | Inherited: {}", target_name, target_type, ace.is_inherited),
                    });
                }
            }
        }
        r
    };

    for u in &data.users {
        rows.extend(collect_aces(&u.aces, u.properties.name.as_deref().unwrap_or("?"), "User"));
    }
    for g in &data.groups {
        rows.extend(collect_aces(&g.aces, g.properties.name.as_deref().unwrap_or("?"), "Group"));
    }
    for c in &data.computers {
        rows.extend(collect_aces(&c.aces, c.properties.name.as_deref().unwrap_or("?"), "Computer"));
    }
    for d in &data.domains {
        rows.extend(collect_aces(&d.aces, d.properties.name.as_deref().unwrap_or("?"), "Domain"));
    }
    for o in &data.ous {
        rows.extend(collect_aces(&o.aces, o.properties.name.as_deref().unwrap_or("?"), "OU"));
    }

    rows
}

fn query_foreign_group_members(data: &QueryData) -> Vec<QueryRow> {
    let mut rows = Vec::new();

    // Build group domain map
    let group_domains: HashMap<String, String> = data.groups.iter()
        .filter_map(|g| g.properties.domain.as_ref().map(|d| (g.object_identifier.clone(), d.clone())))
        .collect();

    for g in &data.groups {
        let my_domain = g.properties.domain.as_deref().unwrap_or("");
        if let Some(members) = &g.members {
            for m in members {
                if let Some(member_domain) = group_domains.get(&m.object_identifier) {
                    // Skip self-referencing
                    if m.object_identifier != g.object_identifier && member_domain != my_domain {
                        rows.push(QueryRow {
                            r#type: m.object_type.clone(),
                            name: sid_to_name(data, &m.object_identifier),
                            sid: m.object_identifier.clone(),
                            detail: format!("Foreign member of: {} ({} → {})",
                                g.properties.name.as_deref().unwrap_or("?"), member_domain, my_domain),
                        });
                    }
                }
            }
        }
    }

    rows
}

fn query_vulnerable_cert_templates(data: &QueryData) -> Vec<QueryRow> {
    let mut rows = Vec::new();

    for ct in &data.cert_templates {
        let auth_enabled = ct.properties.authentication_enabled.unwrap_or(false);
        let enrollee_supplies = ct.properties.enrollee_supplies_subject.unwrap_or(false);
        let no_manager = !ct.properties.requires_manager_approval.unwrap_or(false);
        let no_security = ct.properties.no_security_extension.unwrap_or(false);

        // Vulnerable if: authentication enabled AND (enrollee supplies subject OR no security extension)
        if auth_enabled && (enrollee_supplies || no_security) {
            let ekus = ct.properties.ekus.as_ref().map(|e| e.join(", ")).unwrap_or_default();
            rows.push(QueryRow {
                r#type: "CertTemplate".to_string(),
                name: ct.properties.name.clone().unwrap_or_default(),
                sid: ct.object_identifier.clone(),
                detail: format!(
                    "VULNERABLE | EnrolleeSuppliesSubject: {} | NoSecurityExt: {} | NoManagerApproval: {} | EKUs: {}",
                    enrollee_supplies, no_security, no_manager, ekus
                ),
            });
        }
    }

    rows
}

fn query_constrained_delegation(data: &QueryData) -> Vec<QueryRow> {
    let mut rows = Vec::new();

    for u in &data.users {
        if let Some(delegates) = &u.properties.allowed_to_delegate {
            if !delegates.is_empty() {
                rows.push(QueryRow {
                    r#type: "User".to_string(),
                    name: u.properties.name.clone().unwrap_or_default(),
                    sid: u.object_identifier.clone(),
                    detail: format!("Constrained Delegation to: {}", delegates.join(", ")),
                });
            }
        }
    }

    for c in &data.computers {
        if let Some(delegates) = &c.properties.allowed_to_delegate {
            if !delegates.is_empty() {
                rows.push(QueryRow {
                    r#type: "Computer".to_string(),
                    name: c.properties.name.clone().unwrap_or_default(),
                    sid: c.object_identifier.clone(),
                    detail: format!("Constrained Delegation to: {}", delegates.join(", ")),
                });
            }
        }
    }

    rows
}

// ── Advanced Attack Path Queries ──

/// Dangerous ACE right names that grant control
const DANGEROUS_RIGHTS: &[&str] = &[
    "genericall", "generic all",
    "writedacl", "write dacl",
    "writeowner", "write owner",
    "genericwrite", "generic write",
    "forcechangepassword", "force change password",
    "allextendedrights", "all extended rights",
];

fn is_dangerous_right(right: &str) -> bool {
    let lower = right.to_lowercase();
    DANGEROUS_RIGHTS.iter().any(|d| lower.contains(d))
}

/// Build a set of all high-value SIDs
fn build_high_value_sids(data: &QueryData) -> HashSet<String> {
    let mut sids = HashSet::new();
    for u in &data.users { if u.properties.high_value.unwrap_or(false) { sids.insert(u.object_identifier.clone()); } }
    for g in &data.groups { if g.properties.high_value.unwrap_or(false) { sids.insert(g.object_identifier.clone()); } }
    for c in &data.computers { if c.properties.high_value.unwrap_or(false) { sids.insert(c.object_identifier.clone()); } }
    sids
}

/// Build outbound control graph: principal_sid → set of (target_sid, right_name)
fn build_outbound_control(data: &QueryData) -> HashMap<String, Vec<(String, String)>> {
    let mut graph: HashMap<String, Vec<(String, String)>> = HashMap::new();

    let mut add_edge = |principal: &str, target: &str, right: &str| {
        if !principal.is_empty() && !target.is_empty() && principal != target {
            graph.entry(principal.to_string())
                .or_default()
                .push((target.to_string(), right.to_string()));
        }
    };

    // Users
    for u in &data.users {
        if let Some(aces) = &u.aces {
            for ace in aces {
                if is_dangerous_right(&ace.right_name) {
                    add_edge(&ace.principal_sid, &u.object_identifier, &ace.right_name);
                }
            }
        }
    }
    // Groups
    for g in &data.groups {
        if let Some(aces) = &g.aces {
            for ace in aces {
                if is_dangerous_right(&ace.right_name) {
                    add_edge(&ace.principal_sid, &g.object_identifier, &ace.right_name);
                }
            }
        }
    }
    // Computers
    for c in &data.computers {
        if let Some(aces) = &c.aces {
            for ace in aces {
                if is_dangerous_right(&ace.right_name) {
                    add_edge(&ace.principal_sid, &c.object_identifier, &ace.right_name);
                }
            }
        }
    }
    // Domains
    for d in &data.domains {
        if let Some(aces) = &d.aces {
            for ace in aces {
                if is_dangerous_right(&ace.right_name) {
                    add_edge(&ace.principal_sid, &d.object_identifier, &ace.right_name);
                }
            }
        }
    }
    // OUs
    for o in &data.ous {
        if let Some(aces) = &o.aces {
            for ace in aces {
                if is_dangerous_right(&ace.right_name) {
                    add_edge(&ace.principal_sid, &o.object_identifier, &ace.right_name);
                }
            }
        }
    }
    // GPOs
    for g in &data.gpos {
        if let Some(aces) = &g.aces {
            for ace in aces {
                if is_dangerous_right(&ace.right_name) {
                    add_edge(&ace.principal_sid, &g.object_identifier, &ace.right_name);
                }
            }
        }
    }
    // Containers
    for c in &data.containers {
        if let Some(aces) = &c.aces {
            for ace in aces {
                if is_dangerous_right(&ace.right_name) {
                    add_edge(&ace.principal_sid, &c.object_identifier, &ace.right_name);
                }
            }
        }
    }

    graph
}

/// Build full adjacency graph for path finding.
/// Edge types: group membership (member→group), outbound control (principal→target)
fn build_adjacency(data: &QueryData) -> HashMap<String, HashSet<String>> {
    let mut adj: HashMap<String, HashSet<String>> = HashMap::new();

    // Group membership: member → group (MemberOf)
    for g in &data.groups {
        if let Some(members) = &g.members {
            for m in members {
                adj.entry(m.object_identifier.clone())
                    .or_default()
                    .insert(g.object_identifier.clone());
            }
        }
    }

    // Outbound control: principal → target
    let control = build_outbound_control(data);
    for (principal, targets) in &control {
        for (target, _) in targets {
            adj.entry(principal.clone())
                .or_default()
                .insert(target.clone());
        }
    }

    // Sessions: user → computer (HasSession - reverse direction for reachability)
    for c in &data.computers {
        for sr in [&c.sessions, &c.privileged_sessions, &c.registry_sessions].iter() {
            if let Some(sr) = sr {
                if sr.collected {
                    for s in &sr.results {
                        // user has a session on computer → user "reaches" computer
                        adj.entry(s.user_sid.clone())
                            .or_default()
                            .insert(c.object_identifier.clone());
                    }
                }
            }
        }
    }

    // Local admin: member → computer (AdminTo)
    for c in &data.computers {
        if let Some(lgs) = &c.local_groups {
            for lg in lgs {
                for member in &lg.results {
                    adj.entry(member.object_identifier.clone())
                        .or_default()
                        .insert(c.object_identifier.clone());
                }
            }
        }
    }

    adj
}

/// BFS shortest path from start_sid to any target in goal_sids
fn bfs_shortest_path(
    adj: &HashMap<String, HashSet<String>>,
    start: &str,
    goals: &HashSet<String>,
) -> Option<Vec<String>> {
    use std::collections::VecDeque;

    let mut queue: VecDeque<(String, Vec<String>)> = VecDeque::new();
    let mut visited: HashSet<String> = HashSet::new();

    queue.push_back((start.to_string(), vec![start.to_string()]));
    visited.insert(start.to_string());

    while let Some((current, path)) = queue.pop_front() {
        if let Some(neighbors) = adj.get(&current) {
            for neighbor in neighbors {
                if visited.insert(neighbor.clone()) {
                    let mut new_path = path.clone();
                    new_path.push(neighbor.clone());

                    if goals.contains(neighbor) {
                        return Some(new_path);
                    }

                    // Limit path length to prevent runaway BFS
                    if new_path.len() < 12 {
                        queue.push_back((neighbor.clone(), new_path));
                    }
                }
            }
        }
    }

    None
}

/// 1. Large default groups with outbound control
fn query_large_groups_outbound(data: &QueryData) -> Vec<QueryRow> {
    let membership = build_group_membership(data);
    let control = build_outbound_control(data);
    let high_value_sids = build_high_value_sids(data);

    // Well-known default group RIDs
    let default_rids = [
        "-513", // Domain Users
        "-514", // Domain Guests
        "-515", // Domain Computers
        "-498", // Enterprise Read-only Domain Controllers
        "-512", // Domain Admins
        "-516", // Domain Controllers
        "-517", // Cert Publishers
        "-518", // Schema Admins
        "-519", // Enterprise Admins
        "-520", // Group Policy Creator Owners
        "-571", // Allowed RODC Password Replication Group
        "-572", // Denied RODC Password Replication Group
    ];

    let mut rows = Vec::new();

    for g in &data.groups {
        let sid = &g.object_identifier;
        let is_default = default_rids.iter().any(|rid| sid.ends_with(rid));
        if !is_default { continue; }

        // Count recursive members
        let all_members = resolve_all_members(sid, &membership);
        let member_count = all_members.len();

        // Find outbound control edges from this group
        let controlled: HashSet<String> = control.get(sid)
            .map(|edges| edges.iter().map(|(t, _)| t.clone()).collect())
            .unwrap_or_default();

        // Also check control from members of this group
        let mut all_controlled: HashSet<String> = controlled.clone();
        let mut control_details: Vec<String> = Vec::new();

        if !controlled.is_empty() {
            let hv_count = controlled.iter().filter(|t| high_value_sids.contains(*t)).count();
            control_details.push(format!("Direct: {} targets ({} HV)", controlled.len(), hv_count));
        }
        all_controlled.extend(controlled);

        for edge in control.get(sid).unwrap_or(&Vec::new()) {
            all_controlled.insert(edge.0.clone());
        }

        // Only report groups with members > 10 OR groups with outbound control
        if member_count > 10 || !all_controlled.is_empty() {
            let detail = if control_details.is_empty() {
                format!("{} members | No direct outbound control", member_count)
            } else {
                format!("{} members | {}", member_count, control_details.join("; "))
            };

            rows.push(QueryRow {
                r#type: "Group".to_string(),
                name: g.properties.name.clone().unwrap_or_default(),
                sid: sid.clone(),
                detail,
            });
        }
    }

    // Sort by member count descending (most dangerous first)
    rows.sort_by(|a, b| {
        let count_a: i64 = a.detail.split(" members").next().unwrap_or("0").parse().unwrap_or(0);
        let count_b: i64 = b.detail.split(" members").next().unwrap_or("0").parse().unwrap_or(0);
        count_b.cmp(&count_a)
    });

    rows
}

/// 2. Shortest paths from Domain Users to High Value targets
fn query_paths_to_high_value(data: &QueryData) -> Vec<QueryRow> {
    let adj = build_adjacency(data);
    let high_value_sids = build_high_value_sids(data);
    let membership = build_group_membership(data);

    // Find Domain Users groups
    let du_groups = find_group_by_sid_suffix(data, "-513");

    // Resolve all members of Domain Users (recursive)
    let mut start_sids: HashSet<String> = HashSet::new();
    for g in &du_groups {
        start_sids.insert(g.object_identifier.clone());
        let members = resolve_all_members(&g.object_identifier, &membership);
        start_sids.extend(members);
    }

    if start_sids.is_empty() || high_value_sids.is_empty() {
        return vec![QueryRow {
            r#type: "Info".to_string(),
            name: "-".to_string(),
            sid: "-".to_string(),
            detail: "No Domain Users group or High Value targets found".to_string(),
        }];
    }

    // For each high-value target, try to find shortest path from any Domain Users member
    let mut rows = Vec::new();
    let mut found_targets: HashSet<String> = HashSet::new();

    // Try from the Domain Users group SID itself first (group membership propagates)
    for du in &du_groups {
        for hv in &high_value_sids {
            if found_targets.contains(hv) { continue; }

            if let Some(path) = bfs_shortest_path(&adj, &du.object_identifier, &high_value_sids) {
                let target_sid = path.last().unwrap();
                if found_targets.insert(target_sid.clone()) {
                    let path_names: Vec<String> = path.iter()
                        .map(|sid| sid_to_name(data, sid))
                        .collect();

                    rows.push(QueryRow {
                        r#type: "Path".to_string(),
                        name: path_names.last().unwrap_or(&"?".to_string()).clone(),
                        sid: target_sid.clone(),
                        detail: format!("{} hops: {}", path.len() - 1, path_names.join(" -> ")),
                    });
                }
            }
        }
    }

    // Also try from individual Domain User members
    for start in &start_sids {
        if high_value_sids.contains(start) { continue; } // skip self

        if let Some(path) = bfs_shortest_path(&adj, start, &high_value_sids) {
            let target_sid = path.last().unwrap();
            if found_targets.insert(target_sid.clone()) {
                let path_names: Vec<String> = path.iter()
                    .map(|sid| sid_to_name(data, sid))
                    .collect();

                rows.push(QueryRow {
                    r#type: "Path".to_string(),
                    name: path_names.last().unwrap_or(&"?".to_string()).clone(),
                    sid: target_sid.clone(),
                    detail: format!("{} hops: {}", path.len() - 1, path_names.join(" -> ")),
                });
            }
        }
    }

    // Sort by hop count ascending
    rows.sort_by(|a, b| {
        let hops_a: usize = a.detail.split(" hops").next().unwrap_or("99").parse().unwrap_or(99);
        let hops_b: usize = b.detail.split(" hops").next().unwrap_or("99").parse().unwrap_or(99);
        hops_a.cmp(&hops_b)
    });

    rows
}

/// 3. Non-Tier Zero objects with excessive control
fn query_excessive_control(data: &QueryData) -> Vec<QueryRow> {
    let control = build_outbound_control(data);
    let high_value_sids = build_high_value_sids(data);

    // Build a set of all known SIDs for fast lookup
    let all_sids: HashSet<String> = data.users.iter().map(|u| u.object_identifier.clone())
        .chain(data.groups.iter().map(|g| g.object_identifier.clone()))
        .chain(data.computers.iter().map(|c| c.object_identifier.clone()))
        .chain(data.domains.iter().map(|d| d.object_identifier.clone()))
        .chain(data.ous.iter().map(|o| o.object_identifier.clone()))
        .collect();

    // Count unique targets per principal, and how many HV targets
    let mut principal_stats: HashMap<String, (usize, usize, Vec<String>)> = HashMap::new(); // sid → (total, hv_count, top_rights)

    for (principal, edges) in &control {
        // Only count principals that exist in our data
        if !all_sids.contains(principal) { continue; }

        let mut targets: HashSet<String> = HashSet::new();
        let mut hv_count = 0;
        let mut rights_set: HashSet<String> = HashSet::new();

        for (target, right) in edges {
            targets.insert(target.clone());
            if high_value_sids.contains(target) {
                hv_count += 1;
            }
            rights_set.insert(right.clone());
        }

        let total = targets.len();
        let top_rights: Vec<String> = rights_set.into_iter().take(5).collect();

        principal_stats.entry(principal.clone())
            .and_modify(|(t, hv, r)| {
                *t += total;
                *hv += hv_count;
                r.extend(top_rights.clone());
            })
            .or_insert((total, hv_count, top_rights));
    }

    let mut rows = Vec::new();

    for (sid, (total, hv_count, rights)) in &principal_stats {
        // Skip if this is a high-value / Tier Zero object itself
        if high_value_sids.contains(sid) { continue; }

        // Only report objects with excessive control (> 3 targets OR any HV target)
        if *total >= 3 || *hv_count > 0 {
            let name = sid_to_name(data, sid);
            let obj_type = sid_to_type(data, sid);

            rows.push(QueryRow {
                r#type: obj_type,
                name,
                sid: sid.clone(),
                detail: format!(
                    "Controls {} objects ({} Tier Zero) | Rights: {}",
                    total, hv_count, rights.join(", ")
                ),
            });
        }
    }

    // Sort by control count descending
    rows.sort_by(|a, b| {
        let count_a: usize = a.detail.split(" objects").next().unwrap_or("0")
            .trim().parse().unwrap_or(0);
        let count_b: usize = b.detail.split(" objects").next().unwrap_or("0")
            .trim().parse().unwrap_or(0);
        count_b.cmp(&count_a)
    });

    rows
}

/// 4. Non-Tier Zero principals with control of AdminSDHolder / adminCount objects
fn query_control_adminsdholder(data: &QueryData) -> Vec<QueryRow> {
    let high_value_sids = build_high_value_sids(data);

    // Collect all SIDs that are AdminSDHolder protected (adminCount=1)
    let mut adminsdholder_sids: HashSet<String> = HashSet::new();
    for u in &data.users { if u.properties.admin_count.unwrap_or(false) { adminsdholder_sids.insert(u.object_identifier.clone()); } }
    for g in &data.groups { if g.properties.admin_count.unwrap_or(false) { adminsdholder_sids.insert(g.object_identifier.clone()); } }

    // Also include the AdminSDHolder container itself — look for it by name
    for c in &data.containers {
        if c.properties.name.as_ref().map(|n| n.to_uppercase()).unwrap_or_default().contains("ADMINSDHOLDER") {
            adminsdholder_sids.insert(c.object_identifier.clone());
        }
    }

    if adminsdholder_sids.is_empty() {
        return vec![QueryRow {
            r#type: "Info".to_string(),
            name: "-".to_string(),
            sid: "-".to_string(),
            detail: "No AdminSDHolder protected objects found".to_string(),
        }];
    }

    let mut rows = Vec::new();

    // Collect dangerous ACEs on AdminSDHolder protected objects
    let mut check_aces = |aces: &Option<Vec<ACE>>, target_name: &str, _target_sid: &str| {
        if let Some(aces) = aces {
            for ace in aces {
                if is_dangerous_right(&ace.right_name) && !high_value_sids.contains(&ace.principal_sid) {
                    // Check if principal is high-value through group membership
                    let principal_name = sid_to_name(data, &ace.principal_sid);
                    let principal_type = sid_to_type(data, &ace.principal_sid);

                    rows.push(QueryRow {
                        r#type: principal_type,
                        name: principal_name,
                        sid: ace.principal_sid.clone(),
                        detail: format!(
                            "{} on {} (AdminSDHolder protected) | Inherited: {}",
                            ace.right_name, target_name, ace.is_inherited
                        ),
                    });
                }
            }
        }
    };

    for u in &data.users {
        if u.properties.admin_count.unwrap_or(false) {
            let name = u.properties.name.as_deref().unwrap_or("?");
            check_aces(&u.aces, name, &u.object_identifier);
        }
    }
    for g in &data.groups {
        if g.properties.admin_count.unwrap_or(false) {
            let name = g.properties.name.as_deref().unwrap_or("?");
            check_aces(&g.aces, name, &g.object_identifier);
        }
    }
    for c in &data.containers {
        if c.properties.name.as_ref().map(|n| n.to_uppercase()).unwrap_or_default().contains("ADMINSDHOLDER") {
            let name = c.properties.name.as_deref().unwrap_or("?");
            check_aces(&c.aces, name, &c.object_identifier);
        }
    }

    // Deduplicate by (principal_sid, detail)
    let mut seen: HashSet<(String, String)> = HashSet::new();
    rows.retain(|r| {
        let key = (r.sid.clone(), r.detail.clone());
        seen.insert(key)
    });

    rows
}

// ── Extended Query Implementations ──

/// Find all edges that "owned" (high-value / DA) users have on computers
fn query_owned_edges(data: &QueryData) -> Vec<QueryRow> {
    let membership = build_group_membership(data);
    let high_value_sids = build_high_value_sids(data);

    // Build DA set
    let da_groups = find_group_by_sid_suffix(data, "-512");
    let mut owned_sids: HashSet<String> = high_value_sids.clone();
    for g in &da_groups {
        owned_sids.insert(g.object_identifier.clone());
        let members = resolve_all_members(&g.object_identifier, &membership);
        owned_sids.extend(members);
    }

    let mut rows = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new(); // (owned_sid, computer_sid)

    for c in &data.computers {
        let comp_name = c.properties.name.as_deref().unwrap_or("?").to_string();

        // ACE edges
        if let Some(aces) = &c.aces {
            for ace in aces {
                if owned_sids.contains(&ace.principal_sid) {
                    let key = (ace.principal_sid.clone(), c.object_identifier.clone());
                    if seen.insert(key) {
                        rows.push(QueryRow {
                            r#type: "ACE".to_string(),
                            name: sid_to_name(data, &ace.principal_sid),
                            sid: ace.principal_sid.clone(),
                            detail: format!("{} -> {} | Right: {} | Inherited: {}",
                                sid_to_name(data, &ace.principal_sid), comp_name,
                                ace.right_name, ace.is_inherited),
                        });
                    }
                }
            }
        }

        // Local Admin edges
        if let Some(lgs) = &c.local_groups {
            for lg in lgs {
                for member in &lg.results {
                    if owned_sids.contains(&member.object_identifier) {
                        let key = (member.object_identifier.clone(), c.object_identifier.clone());
                        if seen.insert(key) {
                            rows.push(QueryRow {
                                r#type: "LocalAdmin".to_string(),
                                name: sid_to_name(data, &member.object_identifier),
                                sid: member.object_identifier.clone(),
                                detail: format!("Local Admin ({}) on {}", lg.name, comp_name),
                            });
                        }
                    }
                }
            }
        }

        // Session edges (reverse: who has session on this computer)
        for sr in [&c.sessions, &c.privileged_sessions, &c.registry_sessions].iter() {
            if let Some(sr) = sr {
                if sr.collected {
                    for s in &sr.results {
                        if owned_sids.contains(&s.user_sid) {
                            let key = (s.user_sid.clone(), c.object_identifier.clone());
                            if seen.insert(key) {
                                rows.push(QueryRow {
                                    r#type: "Session".to_string(),
                                    name: sid_to_name(data, &s.user_sid),
                                    sid: s.user_sid.clone(),
                                    detail: format!("Has session on {}", comp_name),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    rows
}

/// Kerberoastable users — detailed variant
fn query_kerberoastable_detailed(data: &QueryData) -> Vec<QueryRow> {
    let mut rows = Vec::new();
    for u in &data.users {
        if u.properties.has_spn.unwrap_or(false) {
            let spns = u.properties.service_principal_names.as_ref()
                .map(|s| s.join(", "))
                .unwrap_or_default();
            let pwd_age = u.properties.pwd_last_set.unwrap_or(0);
            let enabled = u.properties.enabled.unwrap_or(true);
            let hv = u.properties.high_value.unwrap_or(false);
            let admin = u.properties.admin_count.unwrap_or(false);

            rows.push(QueryRow {
                r#type: "User".to_string(),
                name: u.properties.name.clone().unwrap_or_default(),
                sid: u.object_identifier.clone(),
                detail: format!(
                    "SPNs: {} | Enabled: {} | HighValue: {} | AdminCount: {} | PwdLastSet: {}",
                    spns, enabled, hv, admin, pwd_age
                ),
            });
        }
    }
    rows
}

/// All computers with unconstrained delegation
fn query_computers_unconstrained(data: &QueryData) -> Vec<QueryRow> {
    let mut rows = Vec::new();
    for c in &data.computers {
        if c.properties.unconstrained_delegation.unwrap_or(false) {
            rows.push(QueryRow {
                r#type: "Computer".to_string(),
                name: c.properties.name.clone().unwrap_or_default(),
                sid: c.object_identifier.clone(),
                detail: format!(
                    "UNCONSTRAINED DELEGATION | OS: {} | DC: {} | Enabled: {}",
                    c.properties.operating_system.as_deref().unwrap_or("?"),
                    c.is_dc.unwrap_or(false),
                    c.properties.enabled.unwrap_or(true)
                ),
            });
        }
    }
    rows
}

/// Shortest paths to Domain Admins from all computers
fn query_paths_da_from_computers(data: &QueryData) -> Vec<QueryRow> {
    let adj = build_adjacency(data);
    let da_groups = find_group_by_sid_suffix(data, "-512");

    // Goal: reach any DA group
    let mut goal_sids: HashSet<String> = HashSet::new();
    for g in &da_groups {
        goal_sids.insert(g.object_identifier.clone());
    }

    if goal_sids.is_empty() {
        return vec![QueryRow {
            r#type: "Info".to_string(),
            name: "-".to_string(),
            sid: "-".to_string(),
            detail: "No Domain Admins group found".to_string(),
        }];
    }

    let mut rows = Vec::new();

    for c in &data.computers {
        if let Some(path) = bfs_shortest_path(&adj, &c.object_identifier, &goal_sids) {
            let path_names: Vec<String> = path.iter()
                .map(|sid| sid_to_name(data, sid))
                .collect();

            rows.push(QueryRow {
                r#type: "Computer".to_string(),
                name: c.properties.name.clone().unwrap_or_default(),
                sid: c.object_identifier.clone(),
                detail: format!("{} hops: {}", path.len() - 1, path_names.join(" -> ")),
            });
        }
    }

    // Sort by hop count
    rows.sort_by(|a, b| {
        let ha: usize = a.detail.split(" hops").next().unwrap_or("99").parse().unwrap_or(99);
        let hb: usize = b.detail.split(" hops").next().unwrap_or("99").parse().unwrap_or(99);
        ha.cmp(&hb)
    });

    rows
}

/// Shortest paths to DA from non-privileged groups (adminCount=false)
fn query_paths_da_from_nonprivileged(data: &QueryData) -> Vec<QueryRow> {
    let adj = build_adjacency(data);
    let da_groups = find_group_by_sid_suffix(data, "-512");

    let mut goal_sids: HashSet<String> = HashSet::new();
    for g in &da_groups {
        goal_sids.insert(g.object_identifier.clone());
    }

    if goal_sids.is_empty() {
        return vec![QueryRow {
            r#type: "Info".to_string(),
            name: "-".to_string(),
            sid: "-".to_string(),
            detail: "No Domain Admins group found".to_string(),
        }];
    }

    let mut rows = Vec::new();

    for g in &data.groups {
        // Skip privileged groups (adminCount=true)
        if g.properties.admin_count.unwrap_or(false) { continue; }
        // Skip DA groups themselves
        if goal_sids.contains(&g.object_identifier) { continue; }

        if let Some(path) = bfs_shortest_path(&adj, &g.object_identifier, &goal_sids) {
            let path_names: Vec<String> = path.iter()
                .map(|sid| sid_to_name(data, sid))
                .collect();

            rows.push(QueryRow {
                r#type: "Group".to_string(),
                name: g.properties.name.clone().unwrap_or_default(),
                sid: g.object_identifier.clone(),
                detail: format!("{} hops: {}", path.len() - 1, path_names.join(" -> ")),
            });
        }
    }

    rows.sort_by(|a, b| {
        let ha: usize = a.detail.split(" hops").next().unwrap_or("99").parse().unwrap_or(99);
        let hb: usize = b.detail.split(" hops").next().unwrap_or("99").parse().unwrap_or(99);
        ha.cmp(&hb)
    });

    rows
}

/// Groups with local admin rights on computers
fn query_groups_local_admin(data: &QueryData) -> Vec<QueryRow> {
    let mut group_admin_count: HashMap<String, (String, usize)> = HashMap::new(); // sid → (name, count)

    for c in &data.computers {
        if let Some(lgs) = &c.local_groups {
            for lg in lgs {
                if lg.name.to_uppercase().contains("ADMINISTRATORS") ||
                   lg.name.to_uppercase().contains("ADMIN") {
                    for member in &lg.results {
                        if member.object_type == "Group" {
                            group_admin_count
                                .entry(member.object_identifier.clone())
                                .and_modify(|(_, count)| *count += 1)
                                .or_insert((sid_to_name(data, &member.object_identifier), 1));
                        }
                    }
                }
            }
        }
    }

    let mut rows: Vec<QueryRow> = group_admin_count.into_iter()
        .map(|(sid, (name, count))| QueryRow {
            r#type: "Group".to_string(),
            name,
            sid,
            detail: format!("Local admin on {} computers", count),
        })
        .collect();

    rows.sort_by(|a, b| {
        let ca: usize = a.detail.split(" computers").next().unwrap_or("0").trim().parse().unwrap_or(0);
        let cb: usize = b.detail.split(" computers").next().unwrap_or("0").trim().parse().unwrap_or(0);
        cb.cmp(&ca)
    });

    rows
}

/// Users with local admin rights on computers
fn query_users_local_admin(data: &QueryData) -> Vec<QueryRow> {
    let mut user_admin_targets: HashMap<String, (String, Vec<String>)> = HashMap::new(); // sid → (name, computer_names)

    for c in &data.computers {
        let comp_name = c.properties.name.as_deref().unwrap_or("?").to_string();
        if let Some(lgs) = &c.local_groups {
            for lg in lgs {
                if lg.name.to_uppercase().contains("ADMINISTRATORS") ||
                   lg.name.to_uppercase().contains("ADMIN") {
                    for member in &lg.results {
                        if member.object_type == "User" {
                            user_admin_targets
                                .entry(member.object_identifier.clone())
                                .and_modify(|(_, targets)| targets.push(comp_name.clone()))
                                .or_insert((sid_to_name(data, &member.object_identifier), vec![comp_name.clone()]));
                        }
                    }
                }
            }
        }
    }

    let mut rows: Vec<QueryRow> = user_admin_targets.into_iter()
        .map(|(sid, (name, targets))| {
            let count = targets.len();
            let sample = targets.into_iter().take(5).collect::<Vec<_>>().join(", ");
            QueryRow {
                r#type: "User".to_string(),
                name,
                sid,
                detail: format!("Local admin on {} computers: {}", count, sample),
            }
        })
        .collect();

    rows.sort_by(|a, b| {
        let ca: usize = a.detail.split(" computers").next().unwrap_or("0").trim().parse().unwrap_or(0);
        let cb: usize = b.detail.split(" computers").next().unwrap_or("0").trim().parse().unwrap_or(0);
        cb.cmp(&ca)
    });

    rows
}

/// Groups that can reset passwords (ForceChangePassword / User-Change-Password ACEs on users)
fn query_groups_reset_password(data: &QueryData) -> Vec<QueryRow> {
    let mut group_reset_count: HashMap<String, (String, usize)> = HashMap::new(); // sid → (name, count)

    for u in &data.users {
        if let Some(aces) = &u.aces {
            for ace in aces {
                let right_lower = ace.right_name.to_lowercase();
                if right_lower.contains("forcechangepassword") ||
                   right_lower.contains("user-change-password") ||
                   right_lower.contains("password") && right_lower.contains("force") {
                    if ace.principal_type == "Group" {
                        group_reset_count
                            .entry(ace.principal_sid.clone())
                            .and_modify(|(_, count)| *count += 1)
                            .or_insert((sid_to_name(data, &ace.principal_sid), 1));
                    }
                }
            }
        }
    }

    let mut rows: Vec<QueryRow> = group_reset_count.into_iter()
        .map(|(sid, (name, count))| QueryRow {
            r#type: "Group".to_string(),
            name,
            sid,
            detail: format!("Can reset passwords of {} users", count),
        })
        .collect();

    rows.sort_by(|a, b| {
        let ca: usize = a.detail.split(" users").next().unwrap_or("0").trim().parse().unwrap_or(0);
        let cb: usize = b.detail.split(" users").next().unwrap_or("0").trim().parse().unwrap_or(0);
        cb.cmp(&ca)
    });

    rows
}

// ── Output formatting ──

pub fn print_results(query_name: &str, rows: &[QueryRow]) {
    println!();
    println!("{}", "=".repeat(80));
    println!("  QUERY: {}", query_name);
    println!("  RESULTS: {} items", rows.len());
    println!("{}", "=".repeat(80));

    if rows.is_empty() {
        println!("  (no results)");
        println!();
        return;
    }

    // Calculate column widths
    let type_w = rows.iter().map(|r| r.r#type.len()).max().unwrap_or(4).max(4);
    let name_w = rows.iter().map(|r| r.name.len()).max().unwrap_or(4).min(50).max(4);
    let sid_w = rows.iter().map(|r| r.sid.len()).max().unwrap_or(3).min(45).max(3);

    println!("  {:<width$}  {:<name_w$}  {:<sid_w$}  DETAIL", "TYPE", "NAME", "SID",
        width = type_w, name_w = name_w, sid_w = sid_w);
    println!("  {}-{}-{}-{}",
        "-".repeat(type_w), "-".repeat(name_w), "-".repeat(sid_w), "-".repeat(40));

    for row in rows {
        let name_display = if row.name.len() > name_w { &row.name[..name_w - 2] } else { &row.name };
        let sid_display = if row.sid.len() > sid_w { &row.sid[..sid_w - 2] } else { &row.sid };
        let detail_display = if row.detail.len() > 80 { format!("{}...", &row.detail[..77]) } else { row.detail.clone() };

        println!("  {:<width$}  {:<name_w$}  {:<sid_w$}  {}",
            row.r#type, name_display, sid_display, detail_display,
            width = type_w, name_w = name_w, sid_w = sid_w);
    }

    println!();
}

pub fn print_query_list() {
    let queries = list_queries();
    let mut current_category = String::new();

    println!();
    println!("{}", "=".repeat(80));
    println!("  PREBUILT QUERIES");
    println!("{}", "=".repeat(80));

    let mut sorted = queries;
    sorted.sort_by(|a, b| a.category.cmp(b.category).then(a.name.cmp(b.name)));

    for q in &sorted {
        if q.category != current_category {
            current_category = q.category.to_string();
            println!();
            println!("  ── {} ──", current_category);
        }
        println!("    {:<30}  {}", format!("--query {}", q.id), q.name);
        println!("    {:<30}  {}", "", q.description);
    }

    println!();
    println!("  Usage: rust-sharphound --query <id> --query-dir <path>");
    println!("         rust-sharphound --query <id>   (queries in-memory after collection)");
    println!();
}
