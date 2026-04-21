pub mod users;
pub mod groups;
pub mod computers;
pub mod domains;
pub mod gpos;
pub mod ous;
pub mod containers;

use std::collections::HashMap;
use crate::types::*;

pub struct CollectionResult {
    pub users: Vec<UserObject>,
    pub groups: Vec<GroupObject>,
    pub computers: Vec<ComputerObject>,
    pub domains: Vec<DomainObject>,
    pub gpos: Vec<GPOObject>,
    pub ous: Vec<OUObject>,
    pub containers: Vec<ContainerObject>,
}

impl CollectionResult {
    pub fn new() -> Self {
        Self {
            users: Vec::new(),
            groups: Vec::new(),
            computers: Vec::new(),
            domains: Vec::new(),
            gpos: Vec::new(),
            ous: Vec::new(),
            containers: Vec::new(),
        }
    }
}

/// Resolves DNs to SIDs/types and SIDs to names/types.
/// Used in Pass 2 to fix cross-references after all objects are collected.
pub struct DnSidResolver {
    dn_to_sid: HashMap<String, (String, String)>,  // DN (upper) -> (SID, Type)
    sid_to_name: HashMap<String, (String, String)>, // SID (upper) -> (Name, Type)
}

impl DnSidResolver {
    pub fn new() -> Self {
        Self {
            dn_to_sid: HashMap::new(),
            sid_to_name: HashMap::new(),
        }
    }

    pub fn add_by_dn(&mut self, dn: Option<&String>, sid: &str, obj_type: &str) {
        if let Some(dn) = dn {
            if !dn.is_empty() && !sid.is_empty() {
                self.dn_to_sid.insert(dn.to_uppercase(), (sid.to_uppercase(), obj_type.to_string()));
            }
        }
    }

    pub fn add_by_sid(&mut self, sid: &str, name: Option<&String>, obj_type: &str) {
        if !sid.is_empty() {
            let name_str = name.cloned().unwrap_or_default();
            self.sid_to_name.insert(sid.to_uppercase(), (name_str, obj_type.to_string()));
        }
    }

    /// Resolve a DN to (SID, Type). Returns ("DN", "Unknown") if not found.
    pub fn resolve_dn(&self, dn: &str) -> (String, String) {
        self.dn_to_sid.get(&dn.to_uppercase())
            .cloned()
            .unwrap_or_else(|| (dn.to_string(), "Unknown".to_string()))
    }

    /// Resolve a SID to (Name, Type). Returns (sid, "Unknown") if not found.
    pub fn resolve_sid(&self, sid: &str) -> (String, String) {
        self.sid_to_name.get(&sid.to_uppercase())
            .cloned()
            .unwrap_or_else(|| (sid.to_string(), "Unknown".to_string()))
    }

    /// Check if a DN is known
    pub fn has_dn(&self, dn: &str) -> bool {
        self.dn_to_sid.contains_key(&dn.to_uppercase())
    }
}

/// Build the DN-SID resolver from all collected objects
pub fn build_dn_resolver(result: &CollectionResult) -> DnSidResolver {
    let mut resolver = DnSidResolver::new();

    for user in &result.users {
        resolver.add_by_dn(user.properties.distinguished_name.as_ref(), &user.object_identifier, "User");
        resolver.add_by_sid(&user.object_identifier, user.properties.name.as_ref(), "User");
    }

    for group in &result.groups {
        resolver.add_by_dn(group.properties.distinguished_name.as_ref(), &group.object_identifier, "Group");
        resolver.add_by_sid(&group.object_identifier, group.properties.name.as_ref(), "Group");
    }

    for computer in &result.computers {
        resolver.add_by_dn(computer.properties.distinguished_name.as_ref(), &computer.object_identifier, "Computer");
        resolver.add_by_sid(&computer.object_identifier, computer.properties.name.as_ref(), "Computer");
    }

    for domain in &result.domains {
        resolver.add_by_dn(domain.properties.distinguished_name.as_ref(), &domain.object_identifier, "Domain");
        resolver.add_by_sid(&domain.object_identifier, domain.properties.name.as_ref(), "Domain");
    }

    for gpo in &result.gpos {
        resolver.add_by_dn(gpo.properties.distinguished_name.as_ref(), &gpo.object_identifier, "GPO");
        resolver.add_by_sid(&gpo.object_identifier, gpo.properties.name.as_ref(), "GPO");
    }

    for ou in &result.ous {
        resolver.add_by_dn(ou.properties.distinguished_name.as_ref(), &ou.object_identifier, "OU");
        resolver.add_by_sid(&ou.object_identifier, ou.properties.name.as_ref(), "OU");
    }

    for container in &result.containers {
        resolver.add_by_dn(container.properties.distinguished_name.as_ref(), &container.object_identifier, "Container");
        resolver.add_by_sid(&container.object_identifier, container.properties.name.as_ref(), "Container");
    }

    resolver
}

// ── Pass 2: Resolution Functions ──

/// Resolve group member DNs to SIDs
pub fn resolve_group_members(result: &mut CollectionResult, resolver: &DnSidResolver) {
    for group in &mut result.groups {
        if let Some(members) = &mut group.members {
            *members = members.drain(..).map(|m| {
                let (sid, obj_type) = resolver.resolve_dn(&m.object_identifier);
                TypedPrincipal {
                    object_identifier: sid,
                    object_type: obj_type,
                }
            }).collect();
        }
    }
}

/// Re-resolve ACE principal types from SIDs
pub fn resolve_aces(result: &mut CollectionResult, resolver: &DnSidResolver) {
    let resolve = |aces: &mut Option<Vec<ACE>>| {
        if let Some(aces) = aces {
            for ace in aces.iter_mut() {
                let (_, obj_type) = resolver.resolve_sid(&ace.principal_sid);
                ace.principal_type = obj_type;
            }
        }
    };

    for user in &mut result.users { resolve(&mut user.aces); }
    for group in &mut result.groups { resolve(&mut group.aces); }
    for computer in &mut result.computers { resolve(&mut computer.aces); }
    for domain in &mut result.domains { resolve(&mut domain.aces); }
    for gpo in &mut result.gpos { resolve(&mut gpo.aces); }
    for ou in &mut result.ous { resolve(&mut ou.aces); }
    for container in &mut result.containers { resolve(&mut container.aces); }
}

/// Get parent DN by stripping the first RDN component
fn parent_dn(dn: &str) -> Option<String> {
    // Find the first comma that's not inside quotes
    let mut depth = 0i32;
    for (i, ch) in dn.char_indices() {
        match ch {
            '\\' => continue,
            '"' => depth = -depth,
            ',' if depth >= 0 => {
                let rest = dn[i + 1..].trim();
                if !rest.is_empty() {
                    return Some(rest.to_string());
                }
                return None;
            }
            _ => {}
        }
    }
    None
}

/// Resolve ContainedBy for all objects
pub fn resolve_contained_by(result: &mut CollectionResult, resolver: &DnSidResolver) {
    let resolve_one = |dn: &str| -> Option<TypedPrincipal> {
        let parent = parent_dn(dn)?;
        let (sid, obj_type) = resolver.resolve_dn(&parent);
        if obj_type != "Unknown" || resolver.has_dn(&parent) {
            Some(TypedPrincipal {
                object_identifier: sid,
                object_type: obj_type,
            })
        } else {
            None
        }
    };

    for user in &mut result.users {
        if let Some(ref dn) = user.properties.distinguished_name {
            user.contained_by = resolve_one(dn);
        }
    }

    for group in &mut result.groups {
        if let Some(ref dn) = group.properties.distinguished_name {
            group.contained_by = resolve_one(dn);
        }
    }

    for computer in &mut result.computers {
        if let Some(ref dn) = computer.properties.distinguished_name {
            computer.contained_by = resolve_one(dn);
        }
    }

    for domain in &mut result.domains {
        // Domains are top-level, ContainedBy is typically the forest root or None
        domain.contained_by = None;
    }

    for gpo in &mut result.gpos {
        if let Some(ref dn) = gpo.properties.distinguished_name {
            gpo.contained_by = resolve_one(dn);
        }
    }

    for ou in &mut result.ous {
        if let Some(ref dn) = ou.properties.distinguished_name {
            ou.contained_by = resolve_one(dn);
        }
    }

    for container in &mut result.containers {
        if let Some(ref dn) = container.properties.distinguished_name {
            container.contained_by = resolve_one(dn);
        }
    }
}

/// Resolve ChildObjects for containers, OUs, and domains
pub fn resolve_child_objects(result: &mut CollectionResult, resolver: &DnSidResolver) {
    let mut children_map: HashMap<String, Vec<TypedPrincipal>> = HashMap::new();

    // Build reverse mapping: parent DN → list of children
    let add_child = |dn: &str, sid: &str, map: &mut HashMap<String, Vec<TypedPrincipal>>| {
        if let Some(parent) = parent_dn(dn) {
            map.entry(parent.to_uppercase())
                .or_default()
                .push(TypedPrincipal {
                    object_identifier: sid.to_string(),
                    object_type: resolver.resolve_sid(sid).1,
                });
        }
    };

    for user in &result.users {
        if let Some(ref dn) = user.properties.distinguished_name {
            add_child(dn, &user.object_identifier, &mut children_map);
        }
    }
    for group in &result.groups {
        if let Some(ref dn) = group.properties.distinguished_name {
            add_child(dn, &group.object_identifier, &mut children_map);
        }
    }
    for computer in &result.computers {
        if let Some(ref dn) = computer.properties.distinguished_name {
            add_child(dn, &computer.object_identifier, &mut children_map);
        }
    }
    for gpo in &result.gpos {
        if let Some(ref dn) = gpo.properties.distinguished_name {
            add_child(dn, &gpo.object_identifier, &mut children_map);
        }
    }
    for ou in &result.ous {
        if let Some(ref dn) = ou.properties.distinguished_name {
            add_child(dn, &ou.object_identifier, &mut children_map);
        }
    }
    for container in &result.containers {
        if let Some(ref dn) = container.properties.distinguished_name {
            add_child(dn, &container.object_identifier, &mut children_map);
        }
    }

    // Apply to domains
    for domain in &mut result.domains {
        if let Some(ref dn) = domain.properties.distinguished_name {
            if let Some(children) = children_map.get(&dn.to_uppercase()) {
                domain.child_objects = Some(children.clone());
            }
        }
    }

    // Apply to OUs
    for ou in &mut result.ous {
        if let Some(ref dn) = ou.properties.distinguished_name {
            if let Some(children) = children_map.get(&dn.to_uppercase()) {
                ou.child_objects = Some(children.clone());
            }
        }
    }

    // Apply to containers
    for container in &mut result.containers {
        if let Some(ref dn) = container.properties.distinguished_name {
            if let Some(children) = children_map.get(&dn.to_uppercase()) {
                container.child_objects = Some(children.clone());
            }
        }
    }
}

/// Parse SPN format (service/host:port or service/host) into SPNTargets
fn parse_spn_target(spn: &str, computer_sid: &str) -> Option<SPNTarget> {
    let parts: Vec<&str> = spn.splitn(2, '/').collect();
    if parts.len() != 2 { return None; }

    let service = parts[0].to_lowercase();
    let host_port = parts[1];

    // Only include interesting services
    if !matches!(service.as_str(), "http" | "https" | "mssql" | "ftp" | "smtp" | "imap" | "pop3" | "ldap" | "cifs" | "host" | "wsman" | "rpc" | "kadmin" | "postgres" | "mysql" | "vnc" | "redis" | "mongod") {
        return None;
    }

    let (host, port) = if host_port.contains(':') {
        let hp: Vec<&str> = host_port.rsplitn(2, ':').collect();
        let port: i32 = hp[0].parse().unwrap_or(0);
        (hp.get(1).unwrap_or(&"").to_string(), port)
    } else {
        (host_port.to_string(), 0)
    };

    if host.is_empty() { return None; }

    Some(SPNTarget {
        computer_sid: computer_sid.to_string(),
        port,
        service,
    })
}

/// Resolve SPNTargets from user and computer SPNs
pub fn resolve_spn_targets(result: &mut CollectionResult, _resolver: &DnSidResolver) {
    // Users with SPNs → kerberoastable targets
    for user in &mut result.users {
        if let Some(ref spns) = user.properties.service_principal_names {
            if !spns.is_empty() {
                user.spn_targets = Some(spns.iter()
                    .filter_map(|spn| parse_spn_target(spn, &user.object_identifier))
                    .collect());
                if user.spn_targets.as_ref().is_none_or(|t| t.is_empty()) {
                    user.spn_targets = None;
                }
            }
        }
    }
}

/// Resolve HasSIDHistory from sIDHistory attributes
pub fn resolve_sid_history(result: &mut CollectionResult, resolver: &DnSidResolver) {
    // Users
    for user in &mut result.users {
        if let Some(ref sids) = user.properties.sid_history {
            if !sids.is_empty() {
                let history: Vec<TypedPrincipal> = sids.iter()
                    .filter_map(|sid| {
                        let sid_str = crate::ldap::client::parse_sid(sid.as_bytes());
                        if sid_str.is_empty() { return None; }
                        let (_, obj_type) = resolver.resolve_sid(&sid_str);
                        Some(TypedPrincipal {
                            object_identifier: sid_str,
                            object_type: obj_type,
                        })
                    }).collect();
                if !history.is_empty() {
                    user.has_sid_history = Some(history);
                }
            }
        }
    }

    // Computers
    for computer in &mut result.computers {
        if let Some(ref sids) = computer.properties.sid_history {
            if !sids.is_empty() {
                let history: Vec<TypedPrincipal> = sids.iter()
                    .filter_map(|sid| {
                        let sid_str = crate::ldap::client::parse_sid(sid.as_bytes());
                        if sid_str.is_empty() { return None; }
                        let (_, obj_type) = resolver.resolve_sid(&sid_str);
                        Some(TypedPrincipal {
                            object_identifier: sid_str,
                            object_type: obj_type,
                        })
                    }).collect();
                if !history.is_empty() {
                    computer.has_sid_history = Some(history);
                }
            }
        }
    }
}

/// Resolve AllowedToAct (RBCD) from msDS-AllowedToActOnBehalfOfOtherIdentity
pub fn resolve_allowed_to_act(result: &mut CollectionResult, resolver: &DnSidResolver) {
    for computer in &mut result.computers {
        // Check if we have the raw SD bytes stored
        if let Some(ref sd_val) = computer.properties.allowed_to_delegate {
            // The allowedToDelegateTo values are SPNs, not SIDs.
            // AllowedToAct comes from msDS-AllowedToActOnBehalfOfOtherIdentity
            // which is a security descriptor stored as binary.
            // For now, this is handled in the collector when the SD is parsed.
            let _ = sd_val;
        }
        // Resolve principal types for any existing allowed_to_act entries
        if let Some(ref mut principals) = computer.allowed_to_act {
            for p in principals.iter_mut() {
                let (_, obj_type) = resolver.resolve_sid(&p.object_identifier);
                p.object_type = obj_type;
            }
        }
    }
}

/// Parse gPLink attribute format: [LDAP://GUID;options][LDAP://GUID;options]
pub fn parse_gplinks(gplink: &str) -> Vec<GPLink> {
    let mut links = Vec::new();
    let trimmed = gplink.trim();
    let mut current = String::new();
    let mut in_bracket = false;

    for ch in trimmed.chars() {
        if ch == '[' {
            in_bracket = true;
            current.clear();
        } else if ch == ']' {
            in_bracket = false;
            if !current.is_empty() {
                let parts: Vec<&str> = current.split(';').collect();
                let guid_raw = parts.first().unwrap_or(&"").trim();
                let guid = guid_raw
                    .strip_prefix("LDAP://")
                    .unwrap_or(guid_raw)
                    .to_uppercase();
                let options: i32 = parts
                    .get(1)
                    .and_then(|o| o.trim().parse().ok())
                    .unwrap_or(0);
                let is_enforced = (options & 2) != 0;
                links.push(GPLink {
                    guid,
                    is_enforced,
                });
            }
        } else if in_bracket {
            current.push(ch);
        }
    }

    links
}
