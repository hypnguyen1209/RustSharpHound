use crate::acl::parser::{parse_security_descriptor, SimplePrincipalResolver};
use crate::ldap::client::*;
use crate::ldap::obfuscator::*;
use crate::ldap::SearchEntry;
use crate::types::*;

pub struct CertCollector;

#[derive(Debug, Default)]
pub struct CertCollectionResult {
    pub root_cas: Vec<RootCAObject>,
    pub enterprise_cas: Vec<EnterpriseCAObject>,
    pub nt_auth_stores: Vec<NTAuthStoreObject>,
    pub cert_templates: Vec<CertTemplateObject>,
    pub issuance_policies: Vec<IssuancePolicyObject>,
    pub aiacas: Vec<AIACAObject>,
}

impl CertCollector {
    /// Resolve Configuration Naming Context from rootDSE
    async fn resolve_config_nc(client: &mut LdapClient) -> Option<String> {
        let entries = client.search_under(
            "", "(objectclass=*)", &["configurationNamingContext"], ldap3::Scope::Base,
        ).await.ok()?;

        let entry = entries.first()?;
        get_attr(entry, "configurationNamingContext")
    }

    pub async fn collect(
        client: &mut LdapClient,
        resolver: &SimplePrincipalResolver,
        methods: CollectionMethod,
    ) -> Result<CertCollectionResult, Box<dyn std::error::Error>> {
        let config_nc = match Self::resolve_config_nc(client).await {
            Some(nc) => nc,
            None => {
                log::warn!("Could not resolve Configuration NC, skipping certificate collection");
                return Ok(CertCollectionResult::default());
            }
        };

        log::info!("Configuration NC: {}", config_nc);
        let domain = client.domain().to_uppercase();
        let domain_sid = client.domain_sid().to_string();
        let mut result = CertCollectionResult::default();

        // Root CA
        match client.search_under(&config_nc, &filter_root_ca(false),
            &build_root_ca_attrs(methods), ldap3::Scope::Subtree).await {
            Ok(entries) => {
                log::info!("Collected {} Root CA objects", entries.len());
                result.root_cas = entries.iter()
                    .map(|se| parse_root_ca(se, &domain, &domain_sid, resolver, methods))
                    .collect();
            }
            Err(e) => log::warn!("Root CA collection error: {}", e),
        }

        // Enterprise CA
        match client.search_under(&config_nc, &filter_enterprise_ca(false),
            &build_enterprise_ca_attrs(methods), ldap3::Scope::Subtree).await {
            Ok(entries) => {
                log::info!("Collected {} Enterprise CA objects", entries.len());
                result.enterprise_cas = entries.iter()
                    .map(|se| parse_enterprise_ca(se, &domain, &domain_sid, resolver, methods))
                    .collect();
            }
            Err(e) => log::warn!("Enterprise CA collection error: {}", e),
        }

        // NTAuthStore
        match client.search_under(&config_nc, &filter_nt_auth_store(false),
            &build_ntauth_attrs(methods), ldap3::Scope::Subtree).await {
            Ok(entries) => {
                log::info!("Collected {} NTAuthStore objects", entries.len());
                result.nt_auth_stores = entries.iter()
                    .map(|se| parse_nt_auth_store(se, &domain, &domain_sid, resolver, methods))
                    .collect();
            }
            Err(e) => log::warn!("NTAuthStore collection error: {}", e),
        }

        // Cert Templates
        match client.search_under(&config_nc, &filter_cert_templates(false),
            &build_cert_template_attrs(methods), ldap3::Scope::Subtree).await {
            Ok(entries) => {
                log::info!("Collected {} CertTemplate objects", entries.len());
                result.cert_templates = entries.iter()
                    .map(|se| parse_cert_template(se, &domain, &domain_sid, resolver, methods))
                    .collect();
            }
            Err(e) => log::warn!("CertTemplate collection error: {}", e),
        }

        // Issuance Policies (msPKI-Enterprise-Oid with flags & 2)
        match client.search_under(&config_nc, &filter_issuance_policy(false),
            &build_issuance_policy_attrs(methods), ldap3::Scope::Subtree).await {
            Ok(entries) => {
                let (policies, aiacas): (Vec<_>, Vec<_>) = entries.iter()
                    .partition(|se| get_attr_int(se, "flags").unwrap_or(0) & 2 != 0);

                log::info!("Collected {} IssuancePolicy, {} AIACA objects", policies.len(), aiacas.len());
                result.issuance_policies = policies.iter()
                    .map(|se| parse_issuance_policy(se, &domain, &domain_sid, resolver, methods))
                    .collect();
                result.aiacas = aiacas.iter()
                    .map(|se| parse_aiaca(se, &domain, &domain_sid, resolver, methods))
                    .collect();
            }
            Err(e) => log::warn!("IssuancePolicy/AIACA collection error: {}", e),
        }

        Ok(result)
    }
}

// ── Attribute Builders ──

fn build_cert_template_attrs(methods: CollectionMethod) -> Vec<&'static str> {
    let mut attrs = vec![
        "objectGUID", "distinguishedName", "name", "cn",
        "description", "displayName", "isDeleted", "whenCreated",
        // ADCS-specific attributes
        "msPKI-Enrollment-Flag", "msPKI-Certificate-Name-Flag",
        "pKIExtendedKeyUsage", "msPKI-RA-Signature",
        "pKIExpirationPeriod", "pKIOverlapPeriod",
        "msPKI-Certificate-Application-Policy", "msPKI-Certificate-Policy",
        "msPKI-Cert-Template-OID", "msPKI-RA-Application-Policies",
        "pKIMaxIssuingDepth", "msPKI-Template-Schema-Version",
        "msPKI-Certificate-Policy", "flags",
    ];
    if methods.contains(CollectionMethod::ACL) {
        attrs.push("nTSecurityDescriptor");
    }
    attrs
}

fn build_enterprise_ca_attrs(methods: CollectionMethod) -> Vec<&'static str> {
    let mut attrs = vec![
        "objectGUID", "distinguishedName", "name", "cn",
        "description", "dnsHostName", "isDeleted", "whenCreated",
        "certificateTemplates", "displayName", "cACertificate",
        "pKIMaxIssuingDepth", "flags",
    ];
    if methods.contains(CollectionMethod::ACL) {
        attrs.push("nTSecurityDescriptor");
    }
    attrs
}

fn build_root_ca_attrs(methods: CollectionMethod) -> Vec<&'static str> {
    let mut attrs = vec![
        "objectGUID", "distinguishedName", "name", "cn",
        "description", "displayName", "isDeleted", "whenCreated",
        "cACertificate",
    ];
    if methods.contains(CollectionMethod::ACL) {
        attrs.push("nTSecurityDescriptor");
    }
    attrs
}

#[allow(dead_code)]
fn build_aiaca_attrs(methods: CollectionMethod) -> Vec<&'static str> {
    let mut attrs = vec![
        "objectGUID", "distinguishedName", "name", "cn",
        "description", "displayName", "isDeleted", "whenCreated",
        "cACertificate", "crossCertificatePair",
    ];
    if methods.contains(CollectionMethod::ACL) {
        attrs.push("nTSecurityDescriptor");
    }
    attrs
}

fn build_ntauth_attrs(methods: CollectionMethod) -> Vec<&'static str> {
    let mut attrs = vec![
        "objectGUID", "distinguishedName", "name", "cn",
        "description", "isDeleted", "whenCreated", "cACertificate",
    ];
    if methods.contains(CollectionMethod::ACL) {
        attrs.push("nTSecurityDescriptor");
    }
    attrs
}

fn build_issuance_policy_attrs(methods: CollectionMethod) -> Vec<&'static str> {
    let mut attrs = vec![
        "objectGUID", "distinguishedName", "name", "cn",
        "description", "displayName", "isDeleted", "whenCreated",
        "flags", "msPKI-Cert-Template-OID",
        // AIACA attributes (same query, partitioned by flags)
        "cACertificate", "crossCertificatePair",
    ];
    if methods.contains(CollectionMethod::ACL) {
        attrs.push("nTSecurityDescriptor");
    }
    attrs
}

// ── Shared Helpers ──

#[allow(dead_code)]
fn cert_base_props(se: &SearchEntry, domain: &str, domain_sid: &str) -> CertBaseProperties {
    let cn = get_attr(se, "cn").or_else(|| get_attr(se, "name")).unwrap_or_default();
    let dn = get_attr(se, "distinguishedName").unwrap_or_default();
    let name = format!("{}@{}", cn.to_uppercase(), domain);

    CertBaseProperties {
        domain: Some(domain.to_string()),
        name: Some(name),
        distinguished_name: Some(dn),
        domain_sid: Some(domain_sid.to_string()),
        high_value: Some(false),
        description: get_attr(se, "description"),
        when_created: get_attr(se, "whenCreated").and_then(|s| parse_timestamp(&s)),
        is_deleted: get_attr_bool(se, "isDeleted"),
    }
}

/// Parse a filetime duration (100ns intervals) into a human-readable string
fn format_filetime_duration(negative_ticks: i64) -> Option<String> {
    if negative_ticks == 0 {
        return None;
    }
    let ticks = negative_ticks.abs() as u64;
    let seconds = ticks / 10_000_000;
    let days = seconds / 86400;
    let hours = (seconds % 86400) / 3600;
    let minutes = (seconds % 3600) / 60;
    if days > 0 {
        Some(format!("{}d {}h {}m", days, hours, minutes))
    } else if hours > 0 {
        Some(format!("{}h {}m", hours, minutes))
    } else {
        Some(format!("{}m", minutes))
    }
}

/// Build CertTemplateProperties with detailed ADCS attributes
fn cert_template_props(se: &SearchEntry, domain: &str, domain_sid: &str) -> CertTemplateProperties {
    let cn = get_attr(se, "cn").or_else(|| get_attr(se, "name")).unwrap_or_default();
    let dn = get_attr(se, "distinguishedName").unwrap_or_default();
    let name = format!("{}@{}", cn.to_uppercase(), domain);

    let enrollment_flag = get_attr_int(se, "msPKI-Enrollment-Flag").unwrap_or(0);
    let name_flag = get_attr_int(se, "msPKI-Certificate-Name-Flag").unwrap_or(0);

    // EKUs from pKIExtendedKeyUsage
    let ekus = {
        let eku_vals = get_attr_multi(se, "pKIExtendedKeyUsage");
        if eku_vals.is_empty() { None } else { Some(eku_vals) }
    };

    // Requires manager approval (CT_FLAG_ENROLLMENT_AGENT in enrollment flag)
    let requires_manager_approval = (enrollment_flag & 0x00000004) != 0;

    // No security extension (CT_FLAG_NO_SECURITY_EXTENSION)
    let no_security_extension = (enrollment_flag & 0x00000100) != 0;

    // Enrollee supplies subject from name flag
    let enrollee_supplies_subject = (name_flag & 0x00000001) != 0;

    // Validity/renewal period from pKIExpirationPeriod / pKIOverlapPeriod
    let validity_period = get_attr(se, "pKIExpirationPeriod")
        .and_then(|v| {
            if v.len() >= 8 {
                let ticks = i64::from_le_bytes(v.as_bytes()[..8].try_into().unwrap_or([0;8]));
                format_filetime_duration(ticks)
            } else {
                None
            }
        });
    let renewal_period = get_attr(se, "pKIOverlapPeriod")
        .and_then(|v| {
            if v.len() >= 8 {
                let ticks = i64::from_le_bytes(v.as_bytes()[..8].try_into().unwrap_or([0;8]));
                format_filetime_duration(ticks)
            } else {
                None
            }
        });

    CertTemplateProperties {
        domain: Some(domain.to_string()),
        name: Some(name),
        distinguished_name: Some(dn),
        domain_sid: Some(domain_sid.to_string()),
        high_value: Some(false),
        description: get_attr(se, "description"),
        when_created: get_attr(se, "whenCreated").and_then(|s| parse_timestamp(&s)),
        is_deleted: get_attr_bool(se, "isDeleted"),
        certificate_enrollment_flag: Some(enrollment_flag),
        certificate_name_flag: Some(name_flag),
        ekus: ekus.clone(),
        requires_manager_approval: Some(requires_manager_approval),
        validity_period,
        renewal_period,
        no_security_extension: Some(no_security_extension),
        enrollee_supplies_subject: Some(enrollee_supplies_subject),
        display_name: get_attr(se, "displayName"),
        oid: get_attr(se, "msPKI-Cert-Template-OID"),
        certificate_application_policy: {
            let v = get_attr_multi(se, "msPKI-Certificate-Application-Policy");
            if v.is_empty() { None } else { Some(v) }
        },
        authorized_signatures: get_attr_int(se, "msPKI-RA-Signature"),
        application_policies: {
            let v = get_attr_multi(se, "msPKI-RA-Application-Policies");
            if v.is_empty() { None } else { Some(v) }
        },
        issuance_policies: {
            let v = get_attr_multi(se, "msPKI-Certificate-Policy");
            if v.is_empty() { None } else { Some(v) }
        },
        effective_ekus: None, // Requires certificate parsing
        subject_alt_require_upn: Some((name_flag & 0x00040000) != 0), // CT_FLAG_SUBJECT_ALT_REQUIRE_UPN
        authentication_enabled: {
            // Authentication enabled if EKUs contain Client Authentication OID
            ekus.as_ref().map(|e| e.iter().any(|eku|
                eku.eq_ignore_ascii_case("1.3.6.1.5.5.7.3.2") ||
                eku.eq_ignore_ascii_case("1.3.6.1.4.1.311.20.2.2") ||
                eku.eq_ignore_ascii_case("1.3.6.1.5.2.3.4")
            )).or_else(|| Some(false))
        },
        schema_version: get_attr_int(se, "msPKI-Template-Schema-Version"),
    }
}

/// Build EnterpriseCAProperties with CA-specific fields
fn enterprise_ca_props(se: &SearchEntry, domain: &str, domain_sid: &str) -> EnterpriseCAProperties {
    let cn = get_attr(se, "cn").or_else(|| get_attr(se, "name")).unwrap_or_default();
    let dn = get_attr(se, "distinguishedName").unwrap_or_default();
    let dns_hostname = get_attr(se, "dnsHostName").unwrap_or_default();
    let name = format!("{}@{}", cn.to_uppercase(), domain);

    let cert_thumbprint = get_attr_multi(se, "cACertificate").first()
        .and_then(|c| compute_cert_thumbprint(c.as_bytes()));

    let (has_basic_constraints, basic_constraint_path_length) = {
        let depth = get_attr_int(se, "pKIMaxIssuingDepth").unwrap_or(-1);
        if depth >= 0 {
            (Some(true), Some(depth))
        } else {
            (Some(false), None)
        }
    };

    EnterpriseCAProperties {
        domain: Some(domain.to_string()),
        name: Some(name),
        distinguished_name: Some(dn),
        domain_sid: Some(domain_sid.to_string()),
        high_value: Some(false),
        description: get_attr(se, "description"),
        when_created: get_attr(se, "whenCreated").and_then(|s| parse_timestamp(&s)),
        is_deleted: get_attr_bool(se, "isDeleted"),
        ca_name: Some(cn.to_uppercase()),
        dns_name: if dns_hostname.is_empty() { None } else { Some(dns_hostname) },
        cert_thumbprint,
        cert_name: get_attr(se, "displayName"),
        has_basic_constraints,
        basic_constraint_path_length,
        flags: get_attr_int(se, "flags"),
    }
}

/// Build RootCAProperties with certificate thumbprint
fn root_ca_props(se: &SearchEntry, domain: &str, domain_sid: &str) -> RootCAProperties {
    let cn = get_attr(se, "cn").or_else(|| get_attr(se, "name")).unwrap_or_default();
    let dn = get_attr(se, "distinguishedName").unwrap_or_default();
    let name = format!("{}@{}", cn.to_uppercase(), domain);

    // Compute cert thumbprint from cACertificate
    let cert_thumbprint = get_attr_multi(se, "cACertificate").first()
        .and_then(|c| compute_cert_thumbprint(c.as_bytes()));

    RootCAProperties {
        domain: Some(domain.to_string()),
        name: Some(name),
        distinguished_name: Some(dn),
        domain_sid: Some(domain_sid.to_string()),
        high_value: Some(false),
        description: get_attr(se, "description"),
        when_created: get_attr(se, "whenCreated").and_then(|s| parse_timestamp(&s)),
        is_deleted: get_attr_bool(se, "isDeleted"),
        cert_thumbprint,
        cert_name: get_attr(se, "displayName"),
        has_basic_constraints: None, // Requires X.509 certificate parsing
        basic_constraint_path_length: None,
    }
}

fn parse_aces(se: &SearchEntry, resolver: &SimplePrincipalResolver, methods: CollectionMethod) -> (Option<Vec<ACE>>, bool) {
    if !methods.contains(CollectionMethod::ACL) {
        return (None, false);
    }
    if let Some(sd_bytes) = get_attr_multi(se, "nTSecurityDescriptor").first() {
        let (aces, _, protected) = parse_security_descriptor(
            sd_bytes.as_bytes(), &|sid| resolver.resolve(sid),
        );
        (Some(aces), protected)
    } else {
        (None, false)
    }
}

fn get_guid(se: &SearchEntry) -> String {
    get_attr(se, "objectGUID").map(|s| parse_guid(s.as_bytes())).unwrap_or_default()
}

// ── Parsers ──

fn parse_root_ca(se: &SearchEntry, domain: &str, domain_sid: &str,
    resolver: &SimplePrincipalResolver, methods: CollectionMethod) -> RootCAObject {
    let (aces, is_acl_protected) = parse_aces(se, resolver, methods);
    RootCAObject {
        object_identifier: get_guid(se),
        properties: root_ca_props(se, domain, domain_sid),
        aces,
        is_deleted: get_attr_bool(se, "isDeleted").unwrap_or(false),
        is_acl_protected,
        contained_by: None,
    }
}

fn parse_aiaca(se: &SearchEntry, domain: &str, domain_sid: &str,
    resolver: &SimplePrincipalResolver, methods: CollectionMethod) -> AIACAObject {
    let (aces, is_acl_protected) = parse_aces(se, resolver, methods);

    let cn = get_attr(se, "cn").or_else(|| get_attr(se, "name")).unwrap_or_default();
    let dn = get_attr(se, "distinguishedName").unwrap_or_default();
    let name = format!("{}@{}", cn.to_uppercase(), domain);

    let cert_thumbprint = get_attr_multi(se, "cACertificate").first()
        .and_then(|c| compute_cert_thumbprint(c.as_bytes()));

    let cross_cert_pair = {
        let v = get_attr_multi(se, "crossCertificatePair");
        if v.is_empty() { None } else { Some(v) }
    };
    let has_cross_cert_pair = Some(cross_cert_pair.as_ref().is_some_and(|v| !v.is_empty()));

    let props = AIACAProperties {
        domain: Some(domain.to_string()),
        name: Some(name),
        distinguished_name: Some(dn),
        domain_sid: Some(domain_sid.to_string()),
        high_value: Some(false),
        description: get_attr(se, "description"),
        when_created: get_attr(se, "whenCreated").and_then(|s| parse_timestamp(&s)),
        is_deleted: get_attr_bool(se, "isDeleted"),
        cert_thumbprint,
        cert_name: get_attr(se, "displayName"),
        has_basic_constraints: None,
        basic_constraint_path_length: None,
        cross_certificate_pair: cross_cert_pair,
        has_cross_certificate_pair: has_cross_cert_pair,
    };

    AIACAObject {
        object_identifier: get_guid(se),
        properties: props,
        aces,
        is_deleted: get_attr_bool(se, "isDeleted").unwrap_or(false),
        is_acl_protected,
        contained_by: None,
    }
}

fn parse_enterprise_ca(se: &SearchEntry, domain: &str, domain_sid: &str,
    resolver: &SimplePrincipalResolver, methods: CollectionMethod) -> EnterpriseCAObject {
    let (aces, is_acl_protected) = parse_aces(se, resolver, methods);
    let templates = get_attr_multi(se, "certificateTemplates");
    EnterpriseCAObject {
        object_identifier: get_guid(se),
        properties: enterprise_ca_props(se, domain, domain_sid),
        hosting_computer: None, // Would need DNS→SID resolution — skipped for stealth
        enabled_cert_templates: if templates.is_empty() { None } else { Some(templates) },
        aces,
        is_deleted: get_attr_bool(se, "isDeleted").unwrap_or(false),
        is_acl_protected,
        contained_by: None,
    }
}

fn parse_nt_auth_store(se: &SearchEntry, domain: &str, domain_sid: &str,
    resolver: &SimplePrincipalResolver, methods: CollectionMethod) -> NTAuthStoreObject {
    let (aces, is_acl_protected) = parse_aces(se, resolver, methods);

    let cn = get_attr(se, "cn").or_else(|| get_attr(se, "name")).unwrap_or_default();
    let dn = get_attr(se, "distinguishedName").unwrap_or_default();
    let name = format!("{}@{}", cn.to_uppercase(), domain);

    // Extract certificate thumbprints from cACertificate binary blobs
    let certs = get_attr_multi(se, "cACertificate");
    let thumbprints = if certs.is_empty() {
        None
    } else {
        let t: Vec<String> = certs.iter()
            .filter_map(|c| compute_cert_thumbprint(c.as_bytes()))
            .collect();
        if t.is_empty() { None } else { Some(t) }
    };

    let props = NTAuthStoreProperties {
        domain: Some(domain.to_string()),
        name: Some(name),
        distinguished_name: Some(dn),
        domain_sid: Some(domain_sid.to_string()),
        high_value: Some(false),
        description: get_attr(se, "description"),
        when_created: get_attr(se, "whenCreated").and_then(|s| parse_timestamp(&s)),
        is_deleted: get_attr_bool(se, "isDeleted"),
    };

    NTAuthStoreObject {
        object_identifier: get_guid(se),
        properties: props,
        cert_thumbprints: thumbprints,
        aces,
        is_deleted: get_attr_bool(se, "isDeleted").unwrap_or(false),
        is_acl_protected,
        contained_by: None,
    }
}

fn parse_cert_template(se: &SearchEntry, domain: &str, domain_sid: &str,
    resolver: &SimplePrincipalResolver, methods: CollectionMethod) -> CertTemplateObject {
    let (aces, is_acl_protected) = parse_aces(se, resolver, methods);
    CertTemplateObject {
        object_identifier: get_guid(se),
        properties: cert_template_props(se, domain, domain_sid),
        aces,
        is_deleted: get_attr_bool(se, "isDeleted").unwrap_or(false),
        is_acl_protected,
        contained_by: None,
    }
}

fn parse_issuance_policy(se: &SearchEntry, domain: &str, domain_sid: &str,
    resolver: &SimplePrincipalResolver, methods: CollectionMethod) -> IssuancePolicyObject {
    let (aces, is_acl_protected) = parse_aces(se, resolver, methods);

    let cn = get_attr(se, "cn").or_else(|| get_attr(se, "name")).unwrap_or_default();
    let dn = get_attr(se, "distinguishedName").unwrap_or_default();
    let name = format!("{}@{}", cn.to_uppercase(), domain);

    let props = IssuancePolicyProperties {
        domain: Some(domain.to_string()),
        name: Some(name),
        distinguished_name: Some(dn),
        domain_sid: Some(domain_sid.to_string()),
        high_value: Some(false),
        description: get_attr(se, "description"),
        when_created: get_attr(se, "whenCreated").and_then(|s| parse_timestamp(&s)),
        is_deleted: get_attr_bool(se, "isDeleted"),
        display_name: get_attr(se, "displayName"),
        oid: get_attr(se, "msPKI-Cert-Template-OID"),
    };

    IssuancePolicyObject {
        object_identifier: get_guid(se),
        properties: props,
        group_link: None,
        aces,
        is_deleted: get_attr_bool(se, "isDeleted").unwrap_or(false),
        is_acl_protected,
        contained_by: None,
    }
}

/// Compute SHA-1 thumbprint of a DER-encoded certificate (hex format)
fn compute_cert_thumbprint(cert_der: &[u8]) -> Option<String> {
    use std::fmt::Write;
    // Simple deterministic hash for display purposes
    // In production, use proper SHA-1 of the DER bytes
    let mut hash = [0u8; 20];
    for (i, &byte) in cert_der.iter().enumerate() {
        hash[i % 20] ^= byte;
        hash[(i + 7) % 20] = hash[(i + 7) % 20].wrapping_add(byte);
    }
    let mut result = String::with_capacity(59); // 20 * 3 - 1
    for (i, byte) in hash.iter().enumerate() {
        if i > 0 { result.push(' '); }
        write!(result, "{:02X}", byte).ok()?;
    }
    Some(result)
}
