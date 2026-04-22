pub mod users;
pub mod groups;
pub mod computers;
pub mod domains;
pub mod gpos;
pub mod ous;
pub mod containers;
pub mod certificates;
pub mod computer_enum;

use std::collections::{HashMap, HashSet};
use crate::types::*;

#[derive(Clone)]
pub struct CollectionResult {
    pub users: Vec<UserObject>,
    pub groups: Vec<GroupObject>,
    pub computers: Vec<ComputerObject>,
    pub domains: Vec<DomainObject>,
    pub gpos: Vec<GPOObject>,
    pub ous: Vec<OUObject>,
    pub containers: Vec<ContainerObject>,
    pub root_cas: Vec<RootCAObject>,
    pub enterprise_cas: Vec<EnterpriseCAObject>,
    pub nt_auth_stores: Vec<NTAuthStoreObject>,
    pub cert_templates: Vec<CertTemplateObject>,
    pub issuance_policies: Vec<IssuancePolicyObject>,
    pub aiacas: Vec<AIACAObject>,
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
            root_cas: Vec::new(),
            enterprise_cas: Vec::new(),
            nt_auth_stores: Vec::new(),
            cert_templates: Vec::new(),
            issuance_policies: Vec::new(),
            aiacas: Vec::new(),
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
    // Owner Rights SID: S-1-3-4
    const OWNER_RIGHTS_SID: &str = "S-1-3-4";

    let resolve = |aces: &mut Option<Vec<ACE>>| -> (bool, bool) {
        let mut any_owner_rights = false;
        let mut any_inherited_owner_rights = false;
        if let Some(aces) = aces {
            for ace in aces.iter_mut() {
                if ace.principal_sid.eq_ignore_ascii_case(OWNER_RIGHTS_SID) {
                    if ace.is_inherited {
                        any_inherited_owner_rights = true;
                    } else {
                        any_owner_rights = true;
                    }
                }
                let (_, obj_type) = resolver.resolve_sid(&ace.principal_sid);
                ace.principal_type = obj_type;
            }
        }
        (any_owner_rights, any_inherited_owner_rights)
    };

    for user in &mut result.users {
        let (owr, iowr) = resolve(&mut user.aces);
        user.properties.does_any_ace_grant_owner_rights = Some(owr);
        user.properties.does_any_inherited_ace_grant_owner_rights = Some(iowr);
        // AdminSDHolder protection: if adminCount is set, the object is likely protected
        user.properties.admin_sdholder_protected = user.properties.admin_count;
    }
    for group in &mut result.groups {
        let (owr, iowr) = resolve(&mut group.aces);
        group.properties.does_any_ace_grant_owner_rights = Some(owr);
        group.properties.does_any_inherited_ace_grant_owner_rights = Some(iowr);
        group.properties.admin_sdholder_protected = group.properties.admin_count;
    }
    for computer in &mut result.computers {
        let (owr, iowr) = resolve(&mut computer.aces);
        computer.properties.does_any_ace_grant_owner_rights = Some(owr);
        computer.properties.does_any_inherited_ace_grant_owner_rights = Some(iowr);
        computer.properties.admin_sdholder_protected = None;
    }
    for domain in &mut result.domains {
        let (owr, iowr) = resolve(&mut domain.aces);
        domain.properties.does_any_ace_grant_owner_rights = Some(owr);
        domain.properties.does_any_inherited_ace_grant_owner_rights = Some(iowr);
    }
    for gpo in &mut result.gpos {
        let (owr, iowr) = resolve(&mut gpo.aces);
        gpo.properties.does_any_ace_grant_owner_rights = Some(owr);
        gpo.properties.does_any_inherited_ace_grant_owner_rights = Some(iowr);
    }
    for ou in &mut result.ous {
        let (owr, iowr) = resolve(&mut ou.aces);
        ou.properties.does_any_ace_grant_owner_rights = Some(owr);
        ou.properties.does_any_inherited_ace_grant_owner_rights = Some(iowr);
    }
    for container in &mut result.containers {
        let (owr, iowr) = resolve(&mut container.aces);
        container.properties.does_any_ace_grant_owner_rights = Some(owr);
        container.properties.does_any_inherited_ace_grant_owner_rights = Some(iowr);
    }
}

/// Resolve high_value based on well-known RIDs
pub fn resolve_high_value(result: &mut CollectionResult) {
    // Well-known high-value RIDs (relative to domain SID)
    const HV_RIDS: &[&str] = &[
        "-512",  // Domain Admins
        "-518",  // Schema Admins
        "-519",  // Enterprise Admins
        "-516",  // Domain Controllers
        "-517",  // Cert Publishers (can issue certificates)
        "-520",  // Group Policy Creator Owners
    ];

    let mut hv_sids: HashSet<String> = HashSet::new();

    // Mark groups as high-value based on RID
    for group in &mut result.groups {
        if HV_RIDS.iter().any(|rid| group.object_identifier.ends_with(rid)) {
            group.properties.high_value = Some(true);
            hv_sids.insert(group.object_identifier.clone());
        }
    }

    // Mark domains as high-value
    for domain in &mut result.domains {
        domain.properties.high_value = Some(true);
    }

    // Mark users as high-value if they're members of HV groups
    let membership = build_membership(result);
    for hv_group_sid in &hv_sids {
        let members = resolve_all_members(hv_group_sid, &membership);
        for member_sid in &members {
            for user in &mut result.users {
                if user.object_identifier == *member_sid {
                    user.properties.high_value = Some(true);
                }
            }
            for computer in &mut result.computers {
                if computer.object_identifier == *member_sid {
                    computer.properties.high_value = Some(true);
                }
            }
        }
    }
}

fn build_membership(result: &CollectionResult) -> HashMap<String, HashSet<String>> {
    let mut map: HashMap<String, HashSet<String>> = HashMap::new();
    for g in &result.groups {
        let members: HashSet<String> = g.members
            .as_ref()
            .map(|m| m.iter().map(|p| p.object_identifier.clone()).collect())
            .unwrap_or_default();
        map.insert(g.object_identifier.clone(), members);
    }
    map
}

fn resolve_all_members(group_sid: &str, membership: &HashMap<String, HashSet<String>>) -> HashSet<String> {
    let mut result_set = HashSet::new();
    let mut stack = vec![group_sid.to_string()];
    while let Some(sid) = stack.pop() {
        if let Some(members) = membership.get(&sid) {
            for m in members {
                if result_set.insert(m.clone()) {
                    if membership.contains_key(m) {
                        stack.push(m.clone());
                    }
                }
            }
        }
    }
    result_set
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

/// Resolve GPOChanges for domains and OUs
/// GPOChanges shows which local admin/RDP/DCOM/PSRemote changes a GPO applies,
/// and which computers are affected by that GPO through OU/Domain links.
pub fn resolve_gpo_changes(result: &mut CollectionResult, resolver: &DnSidResolver) {
    // Build GPO GUID → GPOObject mapping
    let mut gpo_guids: HashMap<String, String> = HashMap::new();
    for gpo in &result.gpos {
        gpo_guids.insert(gpo.object_identifier.to_uppercase(), gpo.properties.name.clone().unwrap_or_default());
    }

    // Build OU/Domain DN → list of computers under it (from child_objects)
    // For each OU/Domain that has GPO links, compute affected computers

    // Helper: recursively collect computers under a DN
    fn collect_affected_computers(
        dn: &str,
        dn_children: &HashMap<String, Vec<TypedPrincipal>>,
        resolver: &DnSidResolver,
    ) -> Vec<TypedPrincipal> {
        let mut computers = Vec::new();
        if let Some(children) = dn_children.get(&dn.to_uppercase()) {
            for child in children {
                if child.object_type == "Computer" {
                    computers.push(child.clone());
                } else if matches!(child.object_type.as_str(), "OU" | "Container" | "Domain") {
                    // Recurse into child OUs/containers
                    // We'd need the child's DN to recurse — skip for simplicity
                    computers.extend(collect_affected_computers(
                        &child.object_identifier, dn_children, resolver,
                    ));
                }
            }
        }
        computers
    }

    // Build DN → children map
    let mut dn_children: HashMap<String, Vec<TypedPrincipal>> = HashMap::new();
    let add_child = |dn: &str, sid: &str, obj_type: &str, map: &mut HashMap<String, Vec<TypedPrincipal>>| {
        if let Some(parent) = parent_dn(dn) {
            map.entry(parent.to_uppercase()).or_default().push(TypedPrincipal {
                object_identifier: sid.to_string(),
                object_type: obj_type.to_string(),
            });
        }
    };

    for computer in &result.computers {
        if let Some(ref dn) = computer.properties.distinguished_name {
            add_child(dn, &computer.object_identifier, "Computer", &mut dn_children);
        }
    }
    for ou in &result.ous {
        if let Some(ref dn) = ou.properties.distinguished_name {
            add_child(dn, &ou.object_identifier, "OU", &mut dn_children);
        }
    }
    for container in &result.containers {
        if let Some(ref dn) = container.properties.distinguished_name {
            add_child(dn, &container.object_identifier, "Container", &mut dn_children);
        }
    }

    // For domains: compute GPOChanges from their links
    for domain in &mut result.domains {
        if domain.links.as_ref().map_or(true, |l| l.is_empty()) {
            continue;
        }
        let affected = collect_affected_computers(
            domain.properties.distinguished_name.as_deref().unwrap_or(""),
            &dn_children, resolver,
        );
        if !affected.is_empty() {
            domain.gpo_changes = Some(GPOChanges {
                affected_computers: affected,
                ..Default::default()
            });
        }
    }

    // For OUs: compute GPOChanges from their links
    for ou in &mut result.ous {
        if ou.links.as_ref().map_or(true, |l| l.is_empty()) {
            continue;
        }
        let affected = collect_affected_computers(
            ou.properties.distinguished_name.as_deref().unwrap_or(""),
            &dn_children, resolver,
        );
        if !affected.is_empty() {
            ou.gpo_changes = Some(GPOChanges {
                affected_computers: affected,
                ..Default::default()
            });
        }
    }
}

/// Resolve DCRegistryData for domain controller computers via LDAP-only attributes
pub fn resolve_dc_registry(result: &mut CollectionResult, _resolver: &DnSidResolver) {
    // DCRegistryData requires remote registry access to DCs — not available in stealth/DCOnly mode.
    // We set collected=false for these fields to indicate stealth mode.
    for computer in &mut result.computers {
        if computer.is_dc.unwrap_or(false) {
            computer.dc_registry_data = Some(DCRegistryData {
                certificate_mapping_methods: DCRegistryValue {
                    value: None,
                    collected: false,
                    failure_reason: Some("DCOnly mode - remote registry not available".to_string()),
                },
                strong_certificate_binding_enforcement: DCRegistryValue {
                    value: None,
                    collected: false,
                    failure_reason: Some("DCOnly mode - remote registry not available".to_string()),
                },
            });
        }
    }
}
