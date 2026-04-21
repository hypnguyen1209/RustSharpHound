use crate::acl::parser::{parse_security_descriptor, SimplePrincipalResolver};
use crate::ldap::client::*;
use crate::ldap::obfuscator::filter_computers_no_msa;
use crate::ldap::SearchEntry;
use crate::types::*;

pub struct ComputerCollector;

impl ComputerCollector {
    pub async fn collect(
        client: &mut LdapClient,
        resolver: &SimplePrincipalResolver,
        methods: CollectionMethod,
    ) -> Result<Vec<ComputerObject>, Box<dyn std::error::Error>> {
        let filter = filter_computers_no_msa(false);
        let attrs = build_computer_attrs(methods);

        let entries = client.paged_search(&filter, &attrs).await?;
        log::info!("Collected {} computer entries", entries.len());

        let domain = client.domain().to_uppercase();
        let domain_sid = client.domain_sid().to_string();

        let mut computers = Vec::new();
        for entry in entries {
            let computer = parse_computer(&entry, &domain, &domain_sid, resolver, methods);
            computers.push(computer);
        }

        Ok(computers)
    }
}

fn build_computer_attrs(methods: CollectionMethod) -> Vec<&'static str> {
    let mut attrs = vec![
        "objectSid", "objectGUID", "distinguishedName", "sAMAccountName",
        "sAMAccountType", "dnsHostName", "isDeleted", "userAccountControl",
        "primaryGroupID",
    ];

    if methods.contains(CollectionMethod::ObjectProps) {
        attrs.extend_from_slice(&[
            "operatingSystem", "pwdLastSet", "lastLogon", "lastLogonTimestamp",
            "servicePrincipalName", "allowedToDelegateTo", "whenCreated",
            "description", "sIDHistory",
            // LAPS attributes (check existence only, never read values)
            "ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime",
        ]);
    }

    if methods.contains(CollectionMethod::ACL) {
        attrs.push("nTSecurityDescriptor");
        attrs.push("msDS-AllowedToActOnBehalfOfOtherIdentity");
    }

    attrs
}

fn parse_computer(
    se: &SearchEntry,
    domain: &str,
    domain_sid: &str,
    resolver: &SimplePrincipalResolver,
    methods: CollectionMethod,
) -> ComputerObject {
    let sid = get_attr(se, "objectSid")
        .map(|s| parse_sid(s.as_bytes()))
        .unwrap_or_default();

    let sam_name = get_attr(se, "sAMAccountName").unwrap_or_default();
    let dn = get_attr(se, "distinguishedName").unwrap_or_default();
    let dns_hostname = get_attr(se, "dnsHostName").unwrap_or_default();
    let uac = get_attr_int(se, "userAccountControl").unwrap_or(0);
    let is_deleted = get_attr_bool(se, "isDeleted").unwrap_or(false);

    // Computer name: use DNS hostname if available, otherwise sAMAccountName without $
    let display_name = if dns_hostname.is_empty() {
        sam_name.trim_end_matches('$').to_uppercase()
    } else {
        dns_hostname.to_uppercase()
    };
    let name = format!("{}.{}", display_name, domain);

    let enabled = !((uac & 2) != 0);
    let unconstrained_delegation = (uac & 0x80000) != 0;
    let trusted_to_auth = (uac & 0x1000000) != 0;
    let has_laps = get_attr(se, "ms-Mcs-AdmPwdExpirationTime").is_some()
        || get_attr(se, "msLAPS-PasswordExpirationTime").is_some();
    let last_logon = get_attr_int(se, "lastLogon").and_then(filetime_to_unix);
    let is_dc = (uac & 8192) != 0;

    let mut props = ComputerProperties {
        domain: Some(domain.to_string()),
        name: Some(name),
        distinguished_name: Some(dn),
        domain_sid: Some(domain_sid.to_string()),
        sam_account_name: Some(sam_name.clone()),
        high_value: Some(false),
        user_account_control: Some(uac),
        enabled: Some(enabled),
        unconstrained_delegation: Some(unconstrained_delegation),
        trusted_to_auth: Some(trusted_to_auth),
        has_laps: Some(has_laps),
        last_logon,
        is_deleted: Some(is_deleted),
        sid_history: Some(get_attr_multi(se, "sIDHistory")),
        description: get_attr(se, "description"),
        ..Default::default()
    };

    if methods.contains(CollectionMethod::ObjectProps) {
        props.operating_system = get_attr(se, "operatingSystem");
        props.pwd_last_set = get_attr_int(se, "pwdLastSet").and_then(filetime_to_unix);
        props.last_logon_timestamp = get_attr_int(se, "lastLogonTimestamp").and_then(filetime_to_unix);
        props.service_principal_names = Some(get_attr_multi(se, "servicePrincipalName"));
        props.allowed_to_delegate = Some(get_attr_multi(se, "allowedToDelegateTo"));
        props.when_created = get_attr(se, "whenCreated").and_then(|s| parse_timestamp(&s));
    }

    // Primary group
    let primary_group_sid = get_attr_int(se, "primaryGroupID")
        .map(|rid| format!("{}-{}", domain_sid, rid));

    // Delegation targets
    let allowed_to_delegate = if methods.contains(CollectionMethod::ObjectProps) {
        let delegates = get_attr_multi(se, "allowedToDelegateTo");
        if delegates.is_empty() {
            None
        } else {
            Some(delegates.iter().map(|d| TypedPrincipal {
                object_identifier: d.clone(),
                object_type: "Computer".to_string(),
            }).collect())
        }
    } else {
        None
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

    // AllowedToAct (RBCD) from msDS-AllowedToActOnBehalfOfOtherIdentity
    let allowed_to_act = if methods.contains(CollectionMethod::ACL) {
        if let Some(rbcd_bytes) = get_attr_multi(se, "msDS-AllowedToActOnBehalfOfOtherIdentity").first() {
            let (rbcd_aces, _, _) = parse_security_descriptor(
                rbcd_bytes.as_bytes(),
                &|sid| resolver.resolve(sid),
            );
            let principals: Vec<TypedPrincipal> = rbcd_aces.iter().map(|ace| {
                TypedPrincipal {
                    object_identifier: ace.principal_sid.clone(),
                    object_type: ace.principal_type.clone(),
                }
            }).collect();
            if principals.is_empty() { None } else { Some(principals) }
        } else {
            None
        }
    } else {
        None
    };

    ComputerObject {
        object_identifier: sid,
        properties: props,
        primary_group_sid,
        allowed_to_delegate,
        allowed_to_act,
        dump_smsa_password: None,
        has_sid_history: None, // Will be resolved in Pass 2
        sessions: None,
        privileged_sessions: None,
        registry_sessions: None,
        local_groups: None,
        user_rights: None,
        is_dc: Some(is_dc),
        domain_sid: Some(domain_sid.to_string()),
        status: Some("DCOnly".to_string()),
        aces,
        is_deleted,
        is_acl_protected,
        ..Default::default()
    }
}
