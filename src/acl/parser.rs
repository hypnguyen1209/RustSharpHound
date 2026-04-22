use crate::types::ACE;
use crate::ldap::client::{parse_sid, LdapClient};
use std::collections::HashMap;

// ── ACE Type Constants ──
const ACE_TYPE_ACCESS_ALLOWED: u8 = 0x00;
const ACE_TYPE_ACCESS_DENIED: u8 = 0x01;
const ACE_TYPE_ACCESS_ALLOWED_OBJECT: u8 = 0x05;
const ACE_TYPE_ACCESS_DENIED_OBJECT: u8 = 0x06;

// ── ACE Flag Constants ──
const ACE_FLAG_INHERITED: u8 = 0x10;
const ACE_FLAG_INHERIT_ONLY: u8 = 0x08;

// ── ACL Right Masks ──
const RIGHT_GENERIC_ALL: u32 = 0x000F01FF;
const RIGHT_GENERIC_WRITE: u32 = 0x00020028;
const RIGHT_WRITE_DAC: u32 = 0x00040000;
const RIGHT_WRITE_OWNER: u32 = 0x00080000;
const RIGHT_DS_CONTROL_ACCESS: u32 = 0x00000100;
const RIGHT_DS_WRITE_PROPERTY: u32 = 0x00000020;
const RIGHT_DS_READ_PROPERTY: u32 = 0x00000010;
const RIGHT_DS_SELF: u32 = 0x00000008;

// ── ACE Right GUIDs ──
const GUID_FORCE_CHANGE_PASSWORD: &str = "00299570-246d-11d0-a768-00aa006e0529";
const GUID_WRITE_MEMBER: &str = "bf9679c0-0de6-11d0-a285-00aa003049e2";
const GUID_MEMBERSHIP: &str = "bc0ac240-79a9-11d0-9020-00c04fc2d4cf";
const GUID_ALLOWED_TO_ACT: &str = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79";
const GUID_WRITE_SPN: &str = "f3a64788-5306-11d1-a9c5-0000f80367c1";
const GUID_REPLICATION_GET_CHANGES: &str = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2";
const GUID_REPLICATION_GET_CHANGES_ALL: &str = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2";
const GUID_REPLICATION_GET_CHANGES_FILTERED: &str = "89e95b76-444d-4c62-991a-0facbeda640c";
const GUID_USER_ACCOUNT_RESTRICTIONS: &str = "4c164200-20c0-11d0-a768-00aa006e0529";
const GUID_WRITE_GPLINK: &str = "f30e3bbe-9ff0-11d1-b603-0000f80367c1";
const GUID_ADD_KEY_CREDENTIAL: &str = "5b47d60f-6090-40b2-9f37-2a4de88f3063";
const GUID_ENROLL: &str = "0e10c968-78fb-11d2-90d4-00c04f79dc55";
const GUID_AUTOENROLL: &str = "a05b8cc2-17bc-4802-a710-e7c15ab866a2";
const GUID_PKI_NAME_FLAG: &str = "ea1dddc4-60ff-416e-8cc0-17cee534bce7";
const GUID_PKI_ENROLLMENT_FLAG: &str = "d15ef7d8-f226-46db-ae79-b34e560bd12c";

// ── Object Type Base GUIDs (for ACE filtering) ──
#[allow(dead_code)]
pub const GUID_USER: &str = "bf967aba-0de6-11d0-a285-00aa003049e2";
#[allow(dead_code)]
pub const GUID_COMPUTER: &str = "bf967a86-0de6-11d0-a285-00aa003049e2";
#[allow(dead_code)]
pub const GUID_GROUP: &str = "bf967a9c-0de6-11d0-a285-00aa003049e2";
#[allow(dead_code)]
pub const GUID_DOMAIN: &str = "19195a5a-6da0-11d0-afd3-00c04fd930c9";
#[allow(dead_code)]
pub const GUID_GPO: &str = "f30e3bc2-9ff0-11d1-b603-0000f80367c1";
#[allow(dead_code)]
pub const GUID_OU: &str = "bf967aa5-0de6-11d0-a285-00aa003049e2";
#[allow(dead_code)]
pub const GUID_CONTAINER: &str = "bf967a8b-0de6-11d0-a285-00aa003049e2";

/// Parse raw ntSecurityDescriptor bytes into BloodHound ACE entries
pub fn parse_security_descriptor(
    sd_bytes: &[u8],
    principal_resolver: &dyn Fn(&str) -> (String, String),
) -> (Vec<ACE>, Option<String>, bool) {
    if sd_bytes.len() < 20 {
        return (Vec::new(), None, false);
    }

    // Security descriptor header
    let _revision = sd_bytes[0];
    let _sbz1 = sd_bytes[1];
    let control = u16::from_le_bytes([sd_bytes[2], sd_bytes[3]]);
    let offset_owner = u32::from_le_bytes([sd_bytes[4], sd_bytes[5], sd_bytes[6], sd_bytes[7]]) as usize;
    let _offset_group = u32::from_le_bytes([sd_bytes[8], sd_bytes[9], sd_bytes[10], sd_bytes[11]]) as usize;
    let _offset_sacl = u32::from_le_bytes([sd_bytes[12], sd_bytes[13], sd_bytes[14], sd_bytes[15]]) as usize;
    let offset_dacl = u32::from_le_bytes([sd_bytes[16], sd_bytes[17], sd_bytes[18], sd_bytes[19]]) as usize;

    let is_protected = (control & 0x1000) != 0; // SE_DACL_PROTECTED

    // Parse owner SID → Owns edge
    let owner_sid = if offset_owner > 0 && offset_owner < sd_bytes.len() {
        Some(parse_sid(&sd_bytes[offset_owner..]))
    } else {
        None
    };

    // Parse DACL
    let mut aces = Vec::new();

    if offset_dacl > 0 && offset_dacl < sd_bytes.len() {
        let dacl = &sd_bytes[offset_dacl..];
        if dacl.len() >= 8 {
            let _dacl_revision = dacl[0];
            let ace_count = u16::from_le_bytes([dacl[4], dacl[5]]) as usize;

            let mut offset = 8; // Skip 8-byte DACL header: Revision+Sbz1+AclSize+AceCount+Sbz2
            for _ in 0..ace_count {
                if offset + 4 > dacl.len() {
                    break;
                }

                let ace_type = dacl[offset];
                let ace_flags = dacl[offset + 1];
                let ace_size = u16::from_le_bytes([dacl[offset + 2], dacl[offset + 3]]) as usize;

                if offset + ace_size > dacl.len() {
                    break;
                }

                let ace_bytes = &dacl[offset..offset + ace_size];

                // Skip denied ACEs
                if ace_type == ACE_TYPE_ACCESS_DENIED || ace_type == ACE_TYPE_ACCESS_DENIED_OBJECT {
                    offset += ace_size;
                    continue;
                }

                // Skip inherit-only ACEs
                if ace_flags & ACE_FLAG_INHERIT_ONLY != 0 {
                    offset += ace_size;
                    continue;
                }

                let is_inherited = (ace_flags & ACE_FLAG_INHERITED) != 0;

                match ace_type {
                    ACE_TYPE_ACCESS_ALLOWED => {
                        parse_standard_ace(ace_bytes, is_inherited, &mut aces, principal_resolver);
                    }
                    ACE_TYPE_ACCESS_ALLOWED_OBJECT => {
                        parse_object_ace(ace_bytes, is_inherited, &mut aces, principal_resolver);
                    }
                    _ => {}
                }

                offset += ace_size;
            }
        }
    }

    (aces, owner_sid, is_protected)
}

/// Parse standard ACE (type 0x00)
fn parse_standard_ace(
    ace: &[u8],
    is_inherited: bool,
    aces: &mut Vec<ACE>,
    resolver: &dyn Fn(&str) -> (String, String),
) {
    if ace.len() < 12 {
        return;
    }

    let mask = u32::from_le_bytes([ace[4], ace[5], ace[6], ace[7]]);
    let sid = parse_sid(&ace[8..]);
    let (principal_sid, principal_type) = resolver(&sid);

    // GenericAll
    if mask & RIGHT_GENERIC_ALL == RIGHT_GENERIC_ALL {
        aces.push(ACE {
            principal_sid: principal_sid.clone(),
            principal_type: principal_type.clone(),
            right_name: "GenericAll".to_string(),
            is_inherited,
        });
        return; // GenericAll supersedes all other rights
    }

    // WriteDacl
    if mask & RIGHT_WRITE_DAC != 0 {
        aces.push(ACE {
            principal_sid: principal_sid.clone(),
            principal_type: principal_type.clone(),
            right_name: "WriteDacl".to_string(),
            is_inherited,
        });
    }

    // WriteOwner
    if mask & RIGHT_WRITE_OWNER != 0 {
        aces.push(ACE {
            principal_sid: principal_sid.clone(),
            principal_type: principal_type.clone(),
            right_name: "WriteOwner".to_string(),
            is_inherited,
        });
    }

    // GenericWrite
    if mask & RIGHT_GENERIC_WRITE == RIGHT_GENERIC_WRITE {
        aces.push(ACE {
            principal_sid: principal_sid.clone(),
            principal_type: principal_type.clone(),
            right_name: "GenericWrite".to_string(),
            is_inherited,
        });
    }

    // ExtendedRight
    if mask & RIGHT_DS_CONTROL_ACCESS != 0 {
        aces.push(ACE {
            principal_sid: principal_sid.clone(),
            principal_type: principal_type.clone(),
            right_name: "AllExtendedRights".to_string(),
            is_inherited,
        });
    }
}

/// Parse object-type ACE (type 0x05)
fn parse_object_ace(
    ace: &[u8],
    is_inherited: bool,
    aces: &mut Vec<ACE>,
    resolver: &dyn Fn(&str) -> (String, String),
) {
    if ace.len() < 24 {
        return;
    }

    let mask = u32::from_le_bytes([ace[4], ace[5], ace[6], ace[7]]);
    let sid = parse_sid(&ace[8..]);
    let (principal_sid, principal_type) = resolver(&sid);

    // Parse object flags and GUIDs
    let object_flags = u32::from_le_bytes([ace[16], ace[17], ace[18], ace[19]]);

    let object_type = if (object_flags & 0x01) != 0 && ace.len() >= 36 {
        Some(format_guid_bytes(&ace[20..32]))
    } else {
        None
    };

    let _inherited_object_type = if (object_flags & 0x02) != 0 {
        let offset = if (object_flags & 0x01) != 0 { 32 } else { 20 };
        if offset + 12 <= ace.len() {
            Some(format_guid_bytes(&ace[offset..offset + 12]))
        } else {
            None
        }
    } else {
        None
    };

    // Resolve rights based on mask and object type
    if mask & RIGHT_GENERIC_ALL == RIGHT_GENERIC_ALL {
        aces.push(ACE {
            principal_sid: principal_sid.clone(),
            principal_type: principal_type.clone(),
            right_name: "GenericAll".to_string(),
            is_inherited,
        });
        return;
    }

    if mask & RIGHT_WRITE_DAC != 0 {
        aces.push(ACE {
            principal_sid: principal_sid.clone(),
            principal_type: principal_type.clone(),
            right_name: "WriteDacl".to_string(),
            is_inherited,
        });
    }

    if mask & RIGHT_WRITE_OWNER != 0 {
        aces.push(ACE {
            principal_sid: principal_sid.clone(),
            principal_type: principal_type.clone(),
            right_name: "WriteOwner".to_string(),
            is_inherited,
        });
    }

    // DS Control Access (Extended Right)
    if mask & RIGHT_DS_CONTROL_ACCESS != 0 {
        if let Some(ref ot) = object_type {
            let right_name = resolve_extended_right(ot);
            aces.push(ACE {
                principal_sid: principal_sid.clone(),
                principal_type: principal_type.clone(),
                right_name,
                is_inherited,
            });
        } else {
            aces.push(ACE {
                principal_sid: principal_sid.clone(),
                principal_type: principal_type.clone(),
                right_name: "AllExtendedRights".to_string(),
                is_inherited,
            });
        }
    }

    // DS Write Property
    if mask & RIGHT_DS_WRITE_PROPERTY != 0 {
        if let Some(ref ot) = object_type {
            let right_name = resolve_write_property(ot);
            aces.push(ACE {
                principal_sid: principal_sid.clone(),
                principal_type: principal_type.clone(),
                right_name,
                is_inherited,
            });
        } else {
            aces.push(ACE {
                principal_sid: principal_sid.clone(),
                principal_type: principal_type.clone(),
                right_name: "GenericWrite".to_string(),
                is_inherited,
            });
        }
    }

    // DS Self (AddSelf)
    if mask & RIGHT_DS_SELF != 0 {
        aces.push(ACE {
            principal_sid: principal_sid.clone(),
            principal_type: principal_type.clone(),
            right_name: "AddSelf".to_string(),
            is_inherited,
        });
    }

    // Read property (for LAPS)
    if mask & RIGHT_DS_READ_PROPERTY != 0 {
        if let Some(ref ot) = object_type {
            if is_laps_guid(ot) {
                aces.push(ACE {
                    principal_sid: principal_sid.clone(),
                    principal_type: principal_type.clone(),
                    right_name: "ReadLAPSPassword".to_string(),
                    is_inherited,
                });
            }
        }
    }
}

/// Resolve extended right GUID to BloodHound edge name
fn resolve_extended_right(guid: &str) -> String {
    match guid.to_lowercase().as_str() {
        g if g == GUID_FORCE_CHANGE_PASSWORD => "ForceChangePassword".to_string(),
        g if g == GUID_REPLICATION_GET_CHANGES => "GetChanges".to_string(),
        g if g == GUID_REPLICATION_GET_CHANGES_ALL => "GetChangesAll".to_string(),
        g if g == GUID_REPLICATION_GET_CHANGES_FILTERED => "GetChangesInFilteredSet".to_string(),
        g if g == GUID_ENROLL => "Enroll".to_string(),
        g if g == GUID_AUTOENROLL => "AutoEnroll".to_string(),
        _ => "AllExtendedRights".to_string(),
    }
}

/// Resolve write property GUID to BloodHound edge name
fn resolve_write_property(guid: &str) -> String {
    match guid.to_lowercase().as_str() {
        g if g == GUID_WRITE_MEMBER => "AddMember".to_string(),
        g if g == GUID_MEMBERSHIP => "AddMember".to_string(),
        g if g == GUID_ALLOWED_TO_ACT => "AddAllowedToAct".to_string(),
        g if g == GUID_WRITE_SPN => "WriteSPN".to_string(),
        g if g == GUID_USER_ACCOUNT_RESTRICTIONS => "WriteAccountRestrictions".to_string(),
        g if g == GUID_WRITE_GPLINK => "WriteGPLink".to_string(),
        g if g == GUID_ADD_KEY_CREDENTIAL => "AddKeyCredentialLink".to_string(),
        g if g == GUID_PKI_NAME_FLAG => "WritePKINameFlag".to_string(),
        g if g == GUID_PKI_ENROLLMENT_FLAG => "WritePKIEnrollmentFlag".to_string(),
        _ => "GenericWrite".to_string(),
    }
}

/// Check if GUID corresponds to LAPS password attributes
fn is_laps_guid(guid: &str) -> bool {
    let g = guid.to_lowercase();
    // ms-mcs-admpwd
    g == "28630ebc-41d5-11d1-a9c2-0000f80367c1"
    // ms-laps-password
        || g == "1a74a18c-cf62-45db-87c3-3c6e48e5ba79"
    // ms-laps-encryptedpassword
        || g == "d0cc6cb0-93f5-4359-99ba-0e7e6bcbf5b3"
}

/// Format 16 bytes as GUID string
fn format_guid_bytes(bytes: &[u8]) -> String {
    if bytes.len() < 16 {
        return String::new();
    }
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[3], bytes[2], bytes[1], bytes[0],
        bytes[5], bytes[4],
        bytes[7], bytes[6],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

/// Simple principal resolver (no LDAP lookup - uses cache)
pub struct SimplePrincipalResolver {
    cache: std::collections::HashMap<String, (String, String)>,
}

impl SimplePrincipalResolver {
    pub fn new() -> Self {
        Self {
            cache: HashMap::new(),
        }
    }

    #[allow(dead_code)]
    pub fn add(&mut self, sid: &str, name: &str, object_type: &str) {
        self.cache.insert(sid.to_uppercase(), (name.to_uppercase(), object_type.to_string()));
    }

    pub fn resolve(&self, sid: &str) -> (String, String) {
        self.cache.get(&sid.to_uppercase())
            .cloned()
            .unwrap_or_else(|| (sid.to_string(), "Unknown".to_string()))
    }
}

// ── Schema GUID Cache ──

/// Cache of GUID → attribute/class name mappings from the Schema NC.
/// Used to resolve ACE object type GUIDs to human-readable right names.
pub struct GuidCache {
    guid_to_name: HashMap<String, String>,
}

impl GuidCache {
    pub fn new() -> Self {
        let mut cache = Self { guid_to_name: HashMap::new() };

        // Pre-populate with known BloodHound GUIDs (fallback if schema query fails)
        cache.insert("00299570-246d-11d0-a768-00aa006e0529", "ForceChangePassword");
        cache.insert("bf9679c0-0de6-11d0-a285-00aa003049e2", "WriteMember");
        cache.insert("bc0ac240-79a9-11d0-9020-00c04fc2d4cf", "Membership");
        cache.insert("3f78c3e5-f79a-46bd-a0b8-9d18116ddc79", "AllowedToAct");
        cache.insert("f3a64788-5306-11d1-a9c5-0000f80367c1", "WriteSPN");
        cache.insert("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "GetChanges");
        cache.insert("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "GetChangesAll");
        cache.insert("89e95b76-444d-4c62-991a-0facbeda640c", "GetChangesInFilteredSet");
        cache.insert("4c164200-20c0-11d0-a768-00aa006e0529", "WriteAccountRestrictions");
        cache.insert("f30e3bbe-9ff0-11d1-b603-0000f80367c1", "WriteGPLink");
        cache.insert("5b47d60f-6090-40b2-9f37-2a4de88f3063", "AddKeyCredentialLink");
        cache.insert("0e10c968-78fb-11d2-90d4-00c04f79dc55", "Enroll");
        cache.insert("a05b8cc2-17bc-4802-a710-e7c15ab866a2", "AutoEnroll");
        cache.insert("ea1dddc4-60ff-416e-8cc0-17cee534bce7", "PKINameFlag");
        cache.insert("d15ef7d8-f226-46db-ae79-b34e560bd12c", "PKIEnrollmentFlag");

        // LAPS GUIDs
        cache.insert("28630ebc-41d5-11d1-a9c2-0000f80367c1", "ms-mcs-admpwd");
        cache.insert("1a74a18c-cf62-45db-87c3-3c6e48e5ba79", "ms-laps-password");
        cache.insert("d0cc6cb0-93f5-4359-99ba-0e7e6bcbf5b3", "ms-laps-encryptedpassword");
        cache.insert("04a1b687-4fe1-46b1-a51f-89fbef4a9541", "ms-mcs-admpwd-read");

        cache
    }

    fn insert(&mut self, guid: &str, name: &str) {
        self.guid_to_name.insert(guid.to_lowercase(), name.to_lowercase());
    }

    /// Query the Schema NC from LDAP to build GUID cache dynamically.
    /// Falls back to hardcoded values if query fails.
    pub async fn build_from_schema(&mut self, client: &mut LdapClient) {
        // Resolve Schema NC from rootDSE
        let schema_nc = match client.search_under(
            "", "(objectclass=*)", &["schemaNamingContext"], ldap3::Scope::Base,
        ).await {
            Ok(entries) => {
                if let Some(entry) = entries.first() {
                    crate::ldap::client::get_attr(entry, "schemaNamingContext").unwrap_or_default()
                } else {
                    log::warn!("No schemaNamingContext in rootDSE");
                    return;
                }
            }
            Err(e) => {
                log::warn!("Failed to query rootDSE for schema NC: {}", e);
                return;
            }
        };

        if schema_nc.is_empty() {
            log::warn!("Empty schemaNamingContext");
            return;
        }

        log::info!("Building GUID cache from Schema NC: {}", schema_nc);

        // Query all schema objects with GUIDs
        let attrs = vec!["schemaIDGUID", "name", "lDAPDisplayName"];
        match client.search_under(&schema_nc, "(schemaidguid=*)", &attrs, ldap3::Scope::Subtree).await {
            Ok(entries) => {
                for entry in &entries {
                    if let Some(guid_bytes) = crate::ldap::client::get_attr(entry, "schemaIDGUID") {
                        let guid = format_guid_bytes(guid_bytes.as_bytes());
                        if guid.is_empty() { continue; }
                        let name = crate::ldap::client::get_attr(entry, "lDAPDisplayName")
                            .or_else(|| crate::ldap::client::get_attr(entry, "name"))
                            .unwrap_or_default();
                        if !name.is_empty() {
                            self.guid_to_name.insert(guid.to_lowercase(), name.to_lowercase());
                        }
                    }
                }
                log::info!("GUID cache built: {} entries from schema", self.guid_to_name.len());
            }
            Err(e) => {
                log::warn!("Failed to query schema NC: {}, using hardcoded GUIDs", e);
            }
        }
    }

    /// Resolve a GUID to a right name using the cache
    #[allow(dead_code)]
    pub fn resolve_right(&self, guid: &str) -> String {
        resolve_extended_right_with_cache(guid, &self.guid_to_name)
    }

    /// Resolve a write property GUID to a right name
    #[allow(dead_code)]
    pub fn resolve_write(&self, guid: &str) -> String {
        resolve_write_property_with_cache(guid, &self.guid_to_name)
    }

    /// Check if GUID is a LAPS-related attribute
    #[allow(dead_code)]
    pub fn is_laps(&self, guid: &str) -> bool {
        let g = guid.to_lowercase();
        if let Some(name) = self.guid_to_name.get(&g) {
            name.contains("admpwd") || name.contains("laps-password") || name.contains("laps-encryptedpassword")
        } else {
            is_laps_guid(guid)
        }
    }

    pub fn len(&self) -> usize {
        self.guid_to_name.len()
    }
}

#[allow(dead_code)]
fn resolve_extended_right_with_cache(guid: &str, _cache: &HashMap<String, String>) -> String {
    let g = guid.to_lowercase();
    // Check known extended rights first
    match g.as_str() {
        "00299570-246d-11d0-a768-00aa006e0529" => return "ForceChangePassword".to_string(),
        "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2" => return "GetChanges".to_string(),
        "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2" => return "GetChangesAll".to_string(),
        "89e95b76-444d-4c62-991a-0facbeda640c" => return "GetChangesInFilteredSet".to_string(),
        "0e10c968-78fb-11d2-90d4-00c04f79dc55" => return "Enroll".to_string(),
        "a05b8cc2-17bc-4802-a710-e7c15ab866a2" => return "AutoEnroll".to_string(),
        _ => {}
    }
    "AllExtendedRights".to_string()
}

#[allow(dead_code)]
fn resolve_write_property_with_cache(guid: &str, cache: &HashMap<String, String>) -> String {
    let g = guid.to_lowercase();
    // Check known write property GUIDs first
    match g.as_str() {
        "bf9679c0-0de6-11d0-a285-00aa003049e2" => return "AddMember".to_string(),
        "bc0ac240-79a9-11d0-9020-00c04fc2d4cf" => return "AddMember".to_string(),
        "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79" => return "AddAllowedToAct".to_string(),
        "f3a64788-5306-11d1-a9c5-0000f80367c1" => return "WriteSPN".to_string(),
        "4c164200-20c0-11d0-a768-00aa006e0529" => return "WriteAccountRestrictions".to_string(),
        "f30e3bbe-9ff0-11d1-b603-0000f80367c1" => return "WriteGPLink".to_string(),
        "5b47d60f-6090-40b2-9f37-2a4de88f3063" => return "AddKeyCredentialLink".to_string(),
        "ea1dddc4-60ff-416e-8cc0-17cee534bce7" => return "WritePKINameFlag".to_string(),
        "d15ef7d8-f226-46db-ae79-b34e560bd12c" => return "WritePKIEnrollmentFlag".to_string(),
        _ => {}
    }
    // If in cache, use "Write{PropertyName}"
    if let Some(name) = cache.get(&g) {
        // Capitalize first letter
        let mut chars = name.chars();
        match chars.next() {
            Some(c) => return format!("Write{}{}", c.to_uppercase(), chars.as_str()),
            None => {}
        }
    }
    "GenericWrite".to_string()
}
