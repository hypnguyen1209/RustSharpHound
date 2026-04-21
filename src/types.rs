use serde::{Deserialize, Serialize};

// ── BloodHound v6 JSON Output Types (100% SharpHound compatible) ──

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct BHMeta {
    pub methods: u32,
    #[serde(rename = "type")]
    pub data_type: String,
    pub count: usize,
    pub version: u32,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct BHOutput<T: Serialize> {
    pub data: Vec<T>,
    pub meta: BHMeta,
}

// ── Common Structures ──

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct TypedPrincipal {
    #[serde(rename = "ObjectIdentifier")]
    pub object_identifier: String,
    #[serde(rename = "ObjectType")]
    pub object_type: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct ACE {
    #[serde(rename = "PrincipalSID")]
    pub principal_sid: String,
    #[serde(rename = "PrincipalType")]
    pub principal_type: String,
    #[serde(rename = "RightName")]
    pub right_name: String,
    #[serde(rename = "IsInherited")]
    pub is_inherited: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct SessionEntry {
    #[serde(rename = "UserSID")]
    pub user_sid: String,
    #[serde(rename = "ComputerSID")]
    pub computer_sid: String,
    #[serde(rename = "LogonType")]
    pub logon_type: Option<i32>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct SessionResult {
    #[serde(rename = "Results")]
    pub results: Vec<SessionEntry>,
    #[serde(rename = "Collected")]
    pub collected: bool,
    #[serde(rename = "FailureReason")]
    pub failure_reason: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct LocalGroupResult {
    #[serde(rename = "ObjectIdentifier")]
    pub object_identifier: String,
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Results")]
    pub results: Vec<TypedPrincipal>,
    #[serde(rename = "LocalNames")]
    pub local_names: Vec<LocalName>,
    #[serde(rename = "Collected")]
    pub collected: bool,
    #[serde(rename = "FailureReason")]
    pub failure_reason: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct LocalName {
    #[serde(rename = "ObjectIdentifier")]
    pub object_identifier: String,
    #[serde(rename = "Name")]
    pub name: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct UserRightsResult {
    #[serde(rename = "Privilege")]
    pub privilege: String,
    #[serde(rename = "Results")]
    pub results: Vec<TypedPrincipal>,
    #[serde(rename = "LocalNames")]
    pub local_names: Vec<LocalName>,
    #[serde(rename = "Collected")]
    pub collected: bool,
    #[serde(rename = "FailureReason")]
    pub failure_reason: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct GPOChanges {
    #[serde(rename = "LocalAdmins")]
    pub local_admins: Vec<TypedPrincipal>,
    #[serde(rename = "RemoteDesktopUsers")]
    pub remote_desktop_users: Vec<TypedPrincipal>,
    #[serde(rename = "DcomUsers")]
    pub dcom_users: Vec<TypedPrincipal>,
    #[serde(rename = "PSRemoteUsers")]
    pub ps_remote_users: Vec<TypedPrincipal>,
    #[serde(rename = "AffectedComputers")]
    pub affected_computers: Vec<TypedPrincipal>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct GPLink {
    #[serde(rename = "IsEnforced")]
    pub is_enforced: bool,
    #[serde(rename = "GUID")]
    pub guid: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct SPNTarget {
    #[serde(rename = "ComputerSID")]
    pub computer_sid: String,
    #[serde(rename = "Port")]
    pub port: i32,
    #[serde(rename = "Service")]
    pub service: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct DCRegistryValue<T: Serialize + Default + Clone> {
    #[serde(rename = "Value")]
    pub value: Option<T>,
    #[serde(rename = "Collected")]
    pub collected: bool,
    #[serde(rename = "FailureReason")]
    pub failure_reason: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct DCRegistryData {
    #[serde(rename = "CertificateMappingMethods")]
    pub certificate_mapping_methods: DCRegistryValue<i64>,
    #[serde(rename = "StrongCertificateBindingEnforcement")]
    pub strong_certificate_binding_enforcement: DCRegistryValue<i64>,
}

// ── User Properties ──

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct UserProperties {
    pub domain: Option<String>,
    pub name: Option<String>,
    #[serde(rename = "distinguishedname")]
    pub distinguished_name: Option<String>,
    #[serde(rename = "domainsid")]
    pub domain_sid: Option<String>,
    #[serde(rename = "samaccountname")]
    pub sam_account_name: Option<String>,
    #[serde(rename = "highvalue")]
    pub high_value: Option<bool>,
    #[serde(rename = "useraccountcontrol")]
    pub user_account_control: Option<i64>,
    pub enabled: Option<bool>,
    #[serde(rename = "admincount")]
    pub admin_count: Option<bool>,
    #[serde(rename = "pwdlastset")]
    pub pwd_last_set: Option<i64>,
    #[serde(rename = "lastlogon")]
    pub last_logon: Option<i64>,
    #[serde(rename = "lastlogontimestamp")]
    pub last_logon_timestamp: Option<i64>,
    #[serde(rename = "description")]
    pub description: Option<String>,
    #[serde(rename = "displayname")]
    pub display_name: Option<String>,
    #[serde(rename = "email")]
    pub email: Option<String>,
    #[serde(rename = "title")]
    pub title: Option<String>,
    #[serde(rename = "homedirectory")]
    pub home_directory: Option<String>,
    #[serde(rename = "serviceprincipalnames")]
    pub service_principal_names: Option<Vec<String>>,
    #[serde(rename = "hasspn")]
    pub has_spn: Option<bool>,
    #[serde(rename = "sidhistory")]
    pub sid_history: Option<Vec<String>>,
    #[serde(rename = "allowedtodelegate")]
    pub allowed_to_delegate: Option<Vec<String>>,
    #[serde(rename = "sensitive")]
    pub sensitive: Option<bool>,
    #[serde(rename = "dontreqpreauth")]
    pub dont_req_preauth: Option<bool>,
    #[serde(rename = "passwordnotreqd")]
    pub password_not_reqd: Option<bool>,
    #[serde(rename = "unconstraineddelegation")]
    pub unconstrained_delegation: Option<bool>,
    #[serde(rename = "trustedtoauth")]
    pub trusted_to_auth: Option<bool>,
    #[serde(rename = "pwdneverexpires")]
    pub pwd_never_expires: Option<bool>,
    #[serde(rename = "whencreated")]
    pub when_created: Option<i64>,
    #[serde(rename = "isdeleted")]
    pub is_deleted: Option<bool>,
}

// ── Group Properties ──

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct GroupProperties {
    pub domain: Option<String>,
    pub name: Option<String>,
    #[serde(rename = "distinguishedname")]
    pub distinguished_name: Option<String>,
    #[serde(rename = "domainsid")]
    pub domain_sid: Option<String>,
    #[serde(rename = "samaccountname")]
    pub sam_account_name: Option<String>,
    #[serde(rename = "highvalue")]
    pub high_value: Option<bool>,
    #[serde(rename = "admincount")]
    pub admin_count: Option<bool>,
    #[serde(rename = "description")]
    pub description: Option<String>,
    #[serde(rename = "whencreated")]
    pub when_created: Option<i64>,
    #[serde(rename = "isdeleted")]
    pub is_deleted: Option<bool>,
}

// ── Computer Properties ──

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct ComputerProperties {
    pub domain: Option<String>,
    pub name: Option<String>,
    #[serde(rename = "distinguishedname")]
    pub distinguished_name: Option<String>,
    #[serde(rename = "domainsid")]
    pub domain_sid: Option<String>,
    #[serde(rename = "samaccountname")]
    pub sam_account_name: Option<String>,
    #[serde(rename = "highvalue")]
    pub high_value: Option<bool>,
    #[serde(rename = "useraccountcontrol")]
    pub user_account_control: Option<i64>,
    pub enabled: Option<bool>,
    #[serde(rename = "unconstraineddelegation")]
    pub unconstrained_delegation: Option<bool>,
    #[serde(rename = "trustedtoauth")]
    pub trusted_to_auth: Option<bool>,
    #[serde(rename = "haslaps")]
    pub has_laps: Option<bool>,
    #[serde(rename = "operatingsystem")]
    pub operating_system: Option<String>,
    #[serde(rename = "pwdlastset")]
    pub pwd_last_set: Option<i64>,
    #[serde(rename = "lastlogon")]
    pub last_logon: Option<i64>,
    #[serde(rename = "lastlogontimestamp")]
    pub last_logon_timestamp: Option<i64>,
    #[serde(rename = "serviceprincipalnames")]
    pub service_principal_names: Option<Vec<String>>,
    #[serde(rename = "sidhistory")]
    pub sid_history: Option<Vec<String>>,
    #[serde(rename = "allowedtodelegate")]
    pub allowed_to_delegate: Option<Vec<String>>,
    #[serde(rename = "description")]
    pub description: Option<String>,
    #[serde(rename = "whencreated")]
    pub when_created: Option<i64>,
    #[serde(rename = "isdeleted")]
    pub is_deleted: Option<bool>,
}

// ── Domain Properties ──

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct DomainProperties {
    pub domain: Option<String>,
    pub name: Option<String>,
    #[serde(rename = "distinguishedname")]
    pub distinguished_name: Option<String>,
    #[serde(rename = "domainsid")]
    pub domain_sid: Option<String>,
    #[serde(rename = "highvalue")]
    pub high_value: Option<bool>,
    #[serde(rename = "description")]
    pub description: Option<String>,
    #[serde(rename = "functionallevel")]
    pub functional_level: Option<String>,
    #[serde(rename = "whencreated")]
    pub when_created: Option<i64>,
    pub collected: Option<bool>,
}

// ── GPO Properties ──

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct GPOProperties {
    pub domain: Option<String>,
    pub name: Option<String>,
    #[serde(rename = "distinguishedname")]
    pub distinguished_name: Option<String>,
    #[serde(rename = "domainsid")]
    pub domain_sid: Option<String>,
    #[serde(rename = "highvalue")]
    pub high_value: Option<bool>,
    #[serde(rename = "description")]
    pub description: Option<String>,
    #[serde(rename = "gpcpath")]
    pub gpc_path: Option<String>,
    #[serde(rename = "whencreated")]
    pub when_created: Option<i64>,
    #[serde(rename = "isdeleted")]
    pub is_deleted: Option<bool>,
}

// ── OU Properties ──

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct OUProperties {
    pub domain: Option<String>,
    pub name: Option<String>,
    #[serde(rename = "distinguishedname")]
    pub distinguished_name: Option<String>,
    #[serde(rename = "domainsid")]
    pub domain_sid: Option<String>,
    #[serde(rename = "highvalue")]
    pub high_value: Option<bool>,
    #[serde(rename = "description")]
    pub description: Option<String>,
    #[serde(rename = "whencreated")]
    pub when_created: Option<i64>,
    #[serde(rename = "blocksinheritance")]
    pub blocks_inheritance: Option<bool>,
    #[serde(rename = "isdeleted")]
    pub is_deleted: Option<bool>,
}

// ── Container Properties ──

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct ContainerProperties {
    pub domain: Option<String>,
    pub name: Option<String>,
    #[serde(rename = "distinguishedname")]
    pub distinguished_name: Option<String>,
    #[serde(rename = "domainsid")]
    pub domain_sid: Option<String>,
    #[serde(rename = "highvalue")]
    pub high_value: Option<bool>,
    #[serde(rename = "description")]
    pub description: Option<String>,
    #[serde(rename = "whencreated")]
    pub when_created: Option<i64>,
    #[serde(rename = "blocksinheritance")]
    pub blocks_inheritance: Option<bool>,
    #[serde(rename = "isaclprotected")]
    pub is_acl_protected_prop: Option<bool>,
    #[serde(rename = "isdeleted")]
    pub is_deleted: Option<bool>,
}

// ── Domain Trust ──

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct DomainTrust {
    #[serde(rename = "TargetDomainSid")]
    pub target_domain_sid: String,
    #[serde(rename = "TargetDomainName")]
    pub target_domain_name: String,
    #[serde(rename = "TrustDirection")]
    pub trust_direction: String,
    #[serde(rename = "TrustType")]
    pub trust_type: String,
    #[serde(rename = "IsTransitive")]
    pub is_transitive: bool,
    #[serde(rename = "SidFilteringEnabled")]
    pub sid_filtering_enabled: bool,
}

impl DomainTrust {
    pub fn resolve_trust_direction(dir: i32) -> String {
        match dir {
            0 => "Disabled".to_string(),
            1 => "Inbound".to_string(),
            2 => "Outbound".to_string(),
            3 => "Bidirectional".to_string(),
            _ => "Unknown".to_string(),
        }
    }

    pub fn resolve_trust_type(tt: i32) -> String {
        match tt {
            1 => "ParentChild".to_string(),
            2 => "TreeRoot".to_string(),
            3 => "Forest".to_string(),
            4 => "External".to_string(),
            _ => "Unknown".to_string(),
        }
    }
}

// ── Full Object Wrappers ──

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct UserObject {
    #[serde(rename = "ObjectIdentifier")]
    pub object_identifier: String,
    #[serde(rename = "Properties")]
    pub properties: UserProperties,
    #[serde(rename = "PrimaryGroupSID")]
    pub primary_group_sid: Option<String>,
    #[serde(rename = "AllowedToDelegate")]
    pub allowed_to_delegate: Option<Vec<TypedPrincipal>>,
    #[serde(rename = "HasSIDHistory")]
    pub has_sid_history: Option<Vec<TypedPrincipal>>,
    #[serde(rename = "SpnTargets")]
    pub spn_targets: Option<Vec<SPNTarget>>,
    #[serde(rename = "Aces")]
    pub aces: Option<Vec<ACE>>,
    #[serde(rename = "IsDeleted")]
    pub is_deleted: bool,
    #[serde(rename = "IsACLProtected")]
    pub is_acl_protected: bool,
    #[serde(rename = "ContainedBy")]
    pub contained_by: Option<TypedPrincipal>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct GroupObject {
    #[serde(rename = "ObjectIdentifier")]
    pub object_identifier: String,
    #[serde(rename = "Properties")]
    pub properties: GroupProperties,
    #[serde(rename = "Members")]
    pub members: Option<Vec<TypedPrincipal>>,
    #[serde(rename = "Aces")]
    pub aces: Option<Vec<ACE>>,
    #[serde(rename = "IsDeleted")]
    pub is_deleted: bool,
    #[serde(rename = "IsACLProtected")]
    pub is_acl_protected: bool,
    #[serde(rename = "ContainedBy")]
    pub contained_by: Option<TypedPrincipal>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct ComputerObject {
    #[serde(rename = "ObjectIdentifier")]
    pub object_identifier: String,
    #[serde(rename = "Properties")]
    pub properties: ComputerProperties,
    #[serde(rename = "PrimaryGroupSID")]
    pub primary_group_sid: Option<String>,
    #[serde(rename = "AllowedToDelegate")]
    pub allowed_to_delegate: Option<Vec<TypedPrincipal>>,
    #[serde(rename = "AllowedToAct")]
    pub allowed_to_act: Option<Vec<TypedPrincipal>>,
    #[serde(rename = "DumpSMSAPassword")]
    pub dump_smsa_password: Option<Vec<TypedPrincipal>>,
    #[serde(rename = "HasSIDHistory")]
    pub has_sid_history: Option<Vec<TypedPrincipal>>,
    #[serde(rename = "Sessions")]
    pub sessions: Option<SessionResult>,
    #[serde(rename = "PrivilegedSessions")]
    pub privileged_sessions: Option<SessionResult>,
    #[serde(rename = "RegistrySessions")]
    pub registry_sessions: Option<SessionResult>,
    #[serde(rename = "LocalGroups")]
    pub local_groups: Option<Vec<LocalGroupResult>>,
    #[serde(rename = "UserRights")]
    pub user_rights: Option<Vec<UserRightsResult>>,
    #[serde(rename = "DCRegistryData")]
    pub dc_registry_data: Option<DCRegistryData>,
    #[serde(rename = "IsDC")]
    pub is_dc: Option<bool>,
    #[serde(rename = "DomainSID")]
    pub domain_sid: Option<String>,
    #[serde(rename = "Status")]
    pub status: Option<String>,
    #[serde(rename = "Aces")]
    pub aces: Option<Vec<ACE>>,
    #[serde(rename = "IsDeleted")]
    pub is_deleted: bool,
    #[serde(rename = "IsACLProtected")]
    pub is_acl_protected: bool,
    #[serde(rename = "ContainedBy")]
    pub contained_by: Option<TypedPrincipal>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct DomainObject {
    #[serde(rename = "ObjectIdentifier")]
    pub object_identifier: String,
    #[serde(rename = "Properties")]
    pub properties: DomainProperties,
    #[serde(rename = "Trusts")]
    pub trusts: Option<Vec<DomainTrust>>,
    #[serde(rename = "Links")]
    pub links: Option<Vec<GPLink>>,
    #[serde(rename = "GPOChanges")]
    pub gpo_changes: Option<GPOChanges>,
    #[serde(rename = "ChildObjects")]
    pub child_objects: Option<Vec<TypedPrincipal>>,
    #[serde(rename = "Aces")]
    pub aces: Option<Vec<ACE>>,
    #[serde(rename = "IsDeleted")]
    pub is_deleted: bool,
    #[serde(rename = "IsACLProtected")]
    pub is_acl_protected: bool,
    #[serde(rename = "ContainedBy")]
    pub contained_by: Option<TypedPrincipal>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct GPOObject {
    #[serde(rename = "ObjectIdentifier")]
    pub object_identifier: String,
    #[serde(rename = "Properties")]
    pub properties: GPOProperties,
    #[serde(rename = "Aces")]
    pub aces: Option<Vec<ACE>>,
    #[serde(rename = "IsDeleted")]
    pub is_deleted: bool,
    #[serde(rename = "IsACLProtected")]
    pub is_acl_protected: bool,
    #[serde(rename = "ContainedBy")]
    pub contained_by: Option<TypedPrincipal>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct OUObject {
    #[serde(rename = "ObjectIdentifier")]
    pub object_identifier: String,
    #[serde(rename = "Properties")]
    pub properties: OUProperties,
    #[serde(rename = "Links")]
    pub links: Option<Vec<GPLink>>,
    #[serde(rename = "ChildObjects")]
    pub child_objects: Option<Vec<TypedPrincipal>>,
    #[serde(rename = "GPOChanges")]
    pub gpo_changes: Option<GPOChanges>,
    #[serde(rename = "Aces")]
    pub aces: Option<Vec<ACE>>,
    #[serde(rename = "IsDeleted")]
    pub is_deleted: bool,
    #[serde(rename = "IsACLProtected")]
    pub is_acl_protected: bool,
    #[serde(rename = "ContainedBy")]
    pub contained_by: Option<TypedPrincipal>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct ContainerObject {
    #[serde(rename = "ObjectIdentifier")]
    pub object_identifier: String,
    #[serde(rename = "Properties")]
    pub properties: ContainerProperties,
    #[serde(rename = "ChildObjects")]
    pub child_objects: Option<Vec<TypedPrincipal>>,
    #[serde(rename = "Aces")]
    pub aces: Option<Vec<ACE>>,
    #[serde(rename = "IsDeleted")]
    pub is_deleted: bool,
    #[serde(rename = "IsACLProtected")]
    pub is_acl_protected: bool,
    #[serde(rename = "ContainedBy")]
    pub contained_by: Option<TypedPrincipal>,
}

// ── Collection Method Flags ──

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct CollectionMethod: u32 {
        const Group          = 1;
        const LocalAdmin     = 2;
        const GPOLocalGroup  = 4;
        const Session        = 8;
        const LoggedOn       = 16;
        const Trusts         = 32;
        const ACL            = 64;
        const Container      = 128;
        const RDP            = 256;
        const ObjectProps    = 512;
        const SessionLoop    = 1024;
        const LoggedOnLoop   = 2048;
        const DCOM           = 4096;
        const SPNTargets     = 8192;
        const PSRemote       = 16384;
        const UserRights     = 32768;
        const Default        = 639;
        const All            = 0xFFFFFFFF;
    }
}

#[allow(dead_code)]
pub fn domain_from_dn(dn: &str) -> String {
    dn.to_lowercase()
        .split(',')
        .filter(|p| p.trim().starts_with("dc="))
        .map(|p| p.trim().strip_prefix("dc=").unwrap_or(p).to_string())
        .collect::<Vec<_>>()
        .join(".")
        .to_uppercase()
}
