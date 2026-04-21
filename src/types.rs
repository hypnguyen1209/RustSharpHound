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
    #[serde(rename = "msa")]
    pub msa: Option<bool>,
    #[serde(rename = "gmsa")]
    pub gmsa: Option<bool>,
    // ACL-related computed properties
    #[serde(rename = "doesanyacegrantownerrights")]
    pub does_any_ace_grant_owner_rights: Option<bool>,
    #[serde(rename = "doesanyinheritedacegrantownerrights")]
    pub does_any_inherited_ace_grant_owner_rights: Option<bool>,
    #[serde(rename = "adminsdholderprotected")]
    pub admin_sdholder_protected: Option<bool>,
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
    #[serde(rename = "doesanyacegrantownerrights")]
    pub does_any_ace_grant_owner_rights: Option<bool>,
    #[serde(rename = "doesanyinheritedacegrantownerrights")]
    pub does_any_inherited_ace_grant_owner_rights: Option<bool>,
    #[serde(rename = "adminsdholderprotected")]
    pub admin_sdholder_protected: Option<bool>,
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
    #[serde(rename = "doesanyacegrantownerrights")]
    pub does_any_ace_grant_owner_rights: Option<bool>,
    #[serde(rename = "doesanyinheritedacegrantownerrights")]
    pub does_any_inherited_ace_grant_owner_rights: Option<bool>,
    #[serde(rename = "adminsdholderprotected")]
    pub admin_sdholder_protected: Option<bool>,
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
    // Password policy
    #[serde(rename = "machineaccountquota")]
    pub machine_account_quota: Option<i64>,
    #[serde(rename = "minpwdlength")]
    pub min_pwd_length: Option<i64>,
    #[serde(rename = "pwdproperties")]
    pub pwd_properties: Option<i64>,
    #[serde(rename = "pwdhistorylength")]
    pub pwd_history_length: Option<i64>,
    #[serde(rename = "lockoutthreshold")]
    pub lockout_threshold: Option<i64>,
    #[serde(rename = "minpwdage")]
    pub min_pwd_age: Option<i64>,
    #[serde(rename = "maxpwdage")]
    pub max_pwd_age: Option<i64>,
    #[serde(rename = "lockoutduration")]
    pub lockout_duration: Option<i64>,
    #[serde(rename = "lockoutobservationwindow")]
    pub lockout_observation_window: Option<i64>,
    #[serde(rename = "doesanyacegrantownerrights")]
    pub does_any_ace_grant_owner_rights: Option<bool>,
    #[serde(rename = "doesanyinheritedacegrantownerrights")]
    pub does_any_inherited_ace_grant_owner_rights: Option<bool>,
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
    #[serde(rename = "gpostatus")]
    pub gpo_status: Option<String>,
    #[serde(rename = "doesanyacegrantownerrights")]
    pub does_any_ace_grant_owner_rights: Option<bool>,
    #[serde(rename = "doesanyinheritedacegrantownerrights")]
    pub does_any_inherited_ace_grant_owner_rights: Option<bool>,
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
    #[serde(rename = "doesanyacegrantownerrights")]
    pub does_any_ace_grant_owner_rights: Option<bool>,
    #[serde(rename = "doesanyinheritedacegrantownerrights")]
    pub does_any_inherited_ace_grant_owner_rights: Option<bool>,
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
    #[serde(rename = "doesanyacegrantownerrights")]
    pub does_any_ace_grant_owner_rights: Option<bool>,
    #[serde(rename = "doesanyinheritedacegrantownerrights")]
    pub does_any_inherited_ace_grant_owner_rights: Option<bool>,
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

// ── Certificate Objects ──

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[allow(dead_code)]
pub struct CertBaseProperties {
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
    #[serde(rename = "isdeleted")]
    pub is_deleted: Option<bool>,
}

/// Extended properties for AIACA
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct AIACAProperties {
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
    #[serde(rename = "isdeleted")]
    pub is_deleted: Option<bool>,
    #[serde(rename = "certthumbprint")]
    pub cert_thumbprint: Option<String>,
    #[serde(rename = "certname")]
    pub cert_name: Option<String>,
    #[serde(rename = "hasbasicconstraints")]
    pub has_basic_constraints: Option<bool>,
    #[serde(rename = "basicconstraintpathlength")]
    pub basic_constraint_path_length: Option<i64>,
    #[serde(rename = "crosscertificatepair")]
    pub cross_certificate_pair: Option<Vec<String>>,
    #[serde(rename = "hascrosscertificatepair")]
    pub has_cross_certificate_pair: Option<bool>,
}

/// Extended properties for NTAuthStore
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct NTAuthStoreProperties {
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
    #[serde(rename = "isdeleted")]
    pub is_deleted: Option<bool>,
}

/// Extended properties for IssuancePolicy
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct IssuancePolicyProperties {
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
    #[serde(rename = "isdeleted")]
    pub is_deleted: Option<bool>,
    #[serde(rename = "displayname")]
    pub display_name: Option<String>,
    #[serde(rename = "oid")]
    pub oid: Option<String>,
}

/// Extended properties for certificate templates (ADCS)
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct CertTemplateProperties {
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
    #[serde(rename = "isdeleted")]
    pub is_deleted: Option<bool>,
    // ADCS-specific properties
    #[serde(rename = "certificateenrollmentflag")]
    pub certificate_enrollment_flag: Option<i64>,
    #[serde(rename = "certificatenameflag")]
    pub certificate_name_flag: Option<i64>,
    #[serde(rename = "ekus")]
    pub ekus: Option<Vec<String>>,
    #[serde(rename = "requiresmanagerapproval")]
    pub requires_manager_approval: Option<bool>,
    #[serde(rename = "validityperiod")]
    pub validity_period: Option<String>,
    #[serde(rename = "renewalperiod")]
    pub renewal_period: Option<String>,
    #[serde(rename = "nosecurityextension")]
    pub no_security_extension: Option<bool>,
    #[serde(rename = "enrolleesuppliessubject")]
    pub enrollee_supplies_subject: Option<bool>,
    #[serde(rename = "displayname")]
    pub display_name: Option<String>,
    #[serde(rename = "oid")]
    pub oid: Option<String>,
    #[serde(rename = "certificateapplicationpolicy")]
    pub certificate_application_policy: Option<Vec<String>>,
    #[serde(rename = "authorizedsignatures")]
    pub authorized_signatures: Option<i64>,
    #[serde(rename = "applicationpolicies")]
    pub application_policies: Option<Vec<String>>,
    #[serde(rename = "issuancepolicies")]
    pub issuance_policies: Option<Vec<String>>,
    #[serde(rename = "effectiveekus")]
    pub effective_ekus: Option<Vec<String>>,
    #[serde(rename = "subjectaltrequireupn")]
    pub subject_alt_require_upn: Option<bool>,
    #[serde(rename = "authenticationenabled")]
    pub authentication_enabled: Option<bool>,
    #[serde(rename = "schemaversion")]
    pub schema_version: Option<i64>,
}

/// Extended properties for Enterprise CA
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct EnterpriseCAProperties {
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
    #[serde(rename = "isdeleted")]
    pub is_deleted: Option<bool>,
    #[serde(rename = "caname")]
    pub ca_name: Option<String>,
    #[serde(rename = "dnsname")]
    pub dns_name: Option<String>,
    #[serde(rename = "certthumbprint")]
    pub cert_thumbprint: Option<String>,
    #[serde(rename = "certname")]
    pub cert_name: Option<String>,
    #[serde(rename = "hasbasicconstraints")]
    pub has_basic_constraints: Option<bool>,
    #[serde(rename = "basicconstraintpathlength")]
    pub basic_constraint_path_length: Option<i64>,
    #[serde(rename = "flags")]
    pub flags: Option<i64>,
}

/// Extended properties for Root CA
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct RootCAProperties {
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
    #[serde(rename = "isdeleted")]
    pub is_deleted: Option<bool>,
    #[serde(rename = "certthumbprint")]
    pub cert_thumbprint: Option<String>,
    #[serde(rename = "certname")]
    pub cert_name: Option<String>,
    #[serde(rename = "hasbasicconstraints")]
    pub has_basic_constraints: Option<bool>,
    #[serde(rename = "basicconstraintpathlength")]
    pub basic_constraint_path_length: Option<i64>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct RootCAObject {
    #[serde(rename = "ObjectIdentifier")]
    pub object_identifier: String,
    #[serde(rename = "Properties")]
    pub properties: RootCAProperties,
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
pub struct AIACAObject {
    #[serde(rename = "ObjectIdentifier")]
    pub object_identifier: String,
    #[serde(rename = "Properties")]
    pub properties: AIACAProperties,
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
pub struct EnterpriseCAObject {
    #[serde(rename = "ObjectIdentifier")]
    pub object_identifier: String,
    #[serde(rename = "Properties")]
    pub properties: EnterpriseCAProperties,
    #[serde(rename = "HostingComputer")]
    pub hosting_computer: Option<String>,
    #[serde(rename = "EnabledCertTemplates")]
    pub enabled_cert_templates: Option<Vec<String>>,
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
pub struct NTAuthStoreObject {
    #[serde(rename = "ObjectIdentifier")]
    pub object_identifier: String,
    #[serde(rename = "Properties")]
    pub properties: NTAuthStoreProperties,
    #[serde(rename = "CertThumbprints")]
    pub cert_thumbprints: Option<Vec<String>>,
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
pub struct CertTemplateObject {
    #[serde(rename = "ObjectIdentifier")]
    pub object_identifier: String,
    #[serde(rename = "Properties")]
    pub properties: CertTemplateProperties,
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
pub struct IssuancePolicyObject {
    #[serde(rename = "ObjectIdentifier")]
    pub object_identifier: String,
    #[serde(rename = "Properties")]
    pub properties: IssuancePolicyProperties,
    #[serde(rename = "GroupLink")]
    pub group_link: Option<TypedPrincipal>,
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
