use crate::acl::parser::{parse_security_descriptor, SimplePrincipalResolver};
use crate::ldap::client::*;
use crate::ldap::obfuscator::{filter_domains, filter_trusted_domains};
use crate::ldap::SearchEntry;
use crate::types::*;

pub struct DomainCollector;

/// AdminSDHolder ACL hash result
#[allow(dead_code)]
pub struct AdminSDHolderResult {
    pub aces: Vec<crate::types::ACE>,
    pub is_protected: bool,
}

impl DomainCollector {
    pub async fn collect(
        client: &mut LdapClient,
        resolver: &SimplePrincipalResolver,
        methods: CollectionMethod,
    ) -> Result<Vec<DomainObject>, Box<dyn std::error::Error>> {
        // Collect domain objects
        let filter = filter_domains(false);
        let attrs = build_domain_attrs(methods);

        let entries = client.paged_search(&filter, &attrs).await?;
        log::info!("Collected {} domain entries", entries.len());

        let domain = client.domain().to_uppercase();
        let domain_sid = client.domain_sid().to_string();

        // Query AdminSDHolder for protection detection
        let _admin_sdholder = if methods.contains(CollectionMethod::ACL) {
            collect_admin_sdholder(client, &domain_sid, resolver).await.ok()
        } else {
            None
        };

        let mut domains = Vec::new();
        for entry in &entries {
            let mut domain_obj = parse_domain(&entry, &domain, &domain_sid, resolver, methods);

            // Collect trust information
            if methods.contains(CollectionMethod::Trusts) {
                let trusts = collect_trusts(client).await.ok();
                domain_obj.trusts = trusts;
            }

            domains.push(domain_obj);
        }

        Ok(domains)
    }
}

/// Query cn=AdminSDHolder,cn=System,{domain_dn} for its ACL
/// Used to detect which principals are protected by AdminSDHolder
async fn collect_admin_sdholder(
    client: &mut LdapClient,
    _domain_sid: &str,
    resolver: &SimplePrincipalResolver,
) -> Result<AdminSDHolderResult, Box<dyn std::error::Error>> {
    let admin_dn = format!("cn=adminsdholder,cn=system,{}",
        crate::ldap::client::domain_to_dn(client.domain()));

    let entries = client.search_under(
        &admin_dn,
        "(objectclass=*)",
        &["nTSecurityDescriptor"],
        ldap3::Scope::Base,
    ).await?;

    if let Some(entry) = entries.first() {
        if let Some(sd_bytes) = get_attr_multi(entry, "nTSecurityDescriptor").first() {
            let (aces, _, is_protected) = parse_security_descriptor(
                sd_bytes.as_bytes(),
                &|sid| resolver.resolve(sid),
            );
            log::info!("AdminSDHolder: {} ACEs, protected={}", aces.len(), is_protected);
            return Ok(AdminSDHolderResult { aces, is_protected });
        }
    }

    Err("AdminSDHolder not found or no SD".into())
}

fn build_domain_attrs(methods: CollectionMethod) -> Vec<&'static str> {
    let mut attrs = vec![
        "objectSid", "objectGUID", "distinguishedName",
        "name", "isDeleted", "gPLink",
    ];

    if methods.contains(CollectionMethod::ObjectProps) {
        attrs.extend_from_slice(&[
            "msDS-Behavior-Version", "whenCreated",
            // Password policy
            "minPwdAge", "maxPwdAge", "minPwdLength", "pwdHistoryLength",
            "pwdProperties", "lockOutDuration", "lockOutObservationWindow",
            "lockOutThreshold", "ms-DS-MachineAccountQuota",
        ]);
    }

    if methods.contains(CollectionMethod::ACL) {
        attrs.push("nTSecurityDescriptor");
    }

    attrs
}

async fn collect_trusts(client: &mut LdapClient) -> Result<Vec<DomainTrust>, Box<dyn std::error::Error>> {
    let filter = filter_trusted_domains(false);
    let attrs = vec![
        "trustAttributes", "securityIdentifier", "trustDirection",
        "trustType", "cn",
    ];

    let entries = client.paged_search(&filter, &attrs).await?;
    let mut trusts = Vec::new();

    for entry in entries {
        let trust_attrs = get_attr_int(&entry, "trustAttributes").unwrap_or(0);
        let trust = DomainTrust {
            target_domain_sid: get_attr(&entry, "securityIdentifier")
                .map(|s| parse_sid(s.as_bytes()))
                .unwrap_or_default(),
            target_domain_name: get_attr(&entry, "cn")
                .unwrap_or_default()
                .to_uppercase(),
            trust_direction: DomainTrust::resolve_trust_direction(
                get_attr_int(&entry, "trustDirection").unwrap_or(0) as i32
            ),
            trust_type: DomainTrust::resolve_trust_type(
                get_attr_int(&entry, "trustType").unwrap_or(0) as i32
            ),
            is_transitive: (trust_attrs & 0x00000001) == 0,
            sid_filtering_enabled: (trust_attrs & 0x00000004) != 0,
        };
        trusts.push(trust);
    }

    log::info!("Collected {} domain trusts", trusts.len());
    Ok(trusts)
}

fn parse_domain(
    se: &SearchEntry,
    domain: &str,
    domain_sid: &str,
    resolver: &SimplePrincipalResolver,
    methods: CollectionMethod,
) -> DomainObject {
    let sid = get_attr(se, "objectSid")
        .map(|s| parse_sid(s.as_bytes()))
        .unwrap_or_default();

    let dn = get_attr(se, "distinguishedName").unwrap_or_default();
    let is_deleted = get_attr_bool(se, "isDeleted").unwrap_or(false);

    let functional_level = get_attr_int(se, "msDS-Behavior-Version")
        .map(|v| match v {
            0 => "Windows 2000".to_string(),
            1 => "Windows 2003 Interim".to_string(),
            2 => "Windows 2003".to_string(),
            3 => "Windows 2008".to_string(),
            4 => "Windows 2008 R2".to_string(),
            5 => "Windows 2012".to_string(),
            6 => "Windows 2012 R2".to_string(),
            7 => "Windows 2016".to_string(),
            8 => "Windows 2019".to_string(),
            9 => "Windows 2022".to_string(),
            10 => "Windows 2025".to_string(),
            _ => format!("Unknown ({})", v),
        });

    let props = DomainProperties {
        domain: Some(domain.to_string()),
        name: Some(domain.to_string()),
        distinguished_name: Some(dn),
        domain_sid: Some(domain_sid.to_string()),
        high_value: Some(false),
        description: get_attr(se, "description"),
        functional_level,
        when_created: get_attr(se, "whenCreated").and_then(|s| parse_timestamp(&s)),
        collected: Some(true),
        // Password policy
        machine_account_quota: get_attr_int(se, "ms-DS-MachineAccountQuota"),
        min_pwd_length: get_attr_int(se, "minPwdLength"),
        pwd_properties: get_attr_int(se, "pwdProperties"),
        pwd_history_length: get_attr_int(se, "pwdHistoryLength"),
        lockout_threshold: get_attr_int(se, "lockOutThreshold"),
        min_pwd_age: get_attr_int(se, "minPwdAge"),
        max_pwd_age: get_attr_int(se, "maxPwdAge"),
        lockout_duration: get_attr_int(se, "lockOutDuration"),
        lockout_observation_window: get_attr_int(se, "lockOutObservationWindow"),
        ..Default::default()
    };

    // ACL processing
    let (aces, _owner, is_acl_protected) = if methods.contains(CollectionMethod::ACL) {
        if let Some(sd_bytes) = get_attr_multi(se, "nTSecurityDescriptor").first() {
            let (aces, owner, protected) = parse_security_descriptor(
                sd_bytes.as_bytes(),
                &|sid| resolver.resolve(sid),
            );
            (Some(aces), owner, protected)
        } else {
            (None, None, false)
        }
    } else {
        (None, None, false)
    };

    // Parse GPO links from gPLink attribute
    let links = get_attr(se, "gPLink")
        .map(|gplink| super::parse_gplinks(&gplink));

    DomainObject {
        object_identifier: sid,
        properties: props,
        trusts: None,
        links,
        gpo_changes: None,
        child_objects: None,
        aces,
        is_deleted,
        is_acl_protected,
        contained_by: None,
    }
}
