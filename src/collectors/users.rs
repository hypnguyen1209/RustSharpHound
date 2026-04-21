use crate::acl::parser::{parse_security_descriptor, SimplePrincipalResolver};
use crate::ldap::client::*;
use crate::ldap::obfuscator::filter_users;
use crate::ldap::SearchEntry;
use crate::types::*;

pub struct UserCollector;

impl UserCollector {
    pub async fn collect(
        client: &mut LdapClient,
        resolver: &SimplePrincipalResolver,
        methods: CollectionMethod,
    ) -> Result<Vec<UserObject>, Box<dyn std::error::Error>> {
        let filter = filter_users(false);
        let attrs = build_user_attrs(methods);

        let entries = client.paged_search(&filter, &attrs).await?;
        log::info!("Collected {} user entries", entries.len());

        let domain = client.domain().to_uppercase();
        let domain_sid = client.domain_sid().to_string();

        let mut users = Vec::new();
        for entry in entries {
            let user = parse_user(&entry, &domain, &domain_sid, resolver, methods);
            users.push(user);
        }

        Ok(users)
    }
}

fn build_user_attrs(methods: CollectionMethod) -> Vec<&'static str> {
    let mut attrs = vec![
        "objectSid", "objectGUID", "distinguishedName", "sAMAccountName",
        "sAMAccountType", "isDeleted", "userAccountControl", "objectClass",
    ];

    if methods.contains(CollectionMethod::ObjectProps) {
        attrs.extend_from_slice(&[
            "pwdLastSet", "lastLogon", "lastLogonTimestamp", "adminCount",
            "description", "displayName", "mail", "title", "homeDirectory",
            "servicePrincipalName", "sIDHistory", "userAccountControl",
            "primaryGroupID", "allowedToDelegateTo", "whenCreated",
        ]);
    }

    if methods.contains(CollectionMethod::ACL) {
        attrs.push("nTSecurityDescriptor");
    }

    attrs
}

fn parse_user(
    se: &SearchEntry,
    domain: &str,
    domain_sid: &str,
    resolver: &SimplePrincipalResolver,
    methods: CollectionMethod,
) -> UserObject {
    let sid = get_attr(se, "objectSid")
        .map(|s| parse_sid(s.as_bytes()))
        .unwrap_or_default();

    let sam_name = get_attr(se, "sAMAccountName").unwrap_or_default();
    let dn = get_attr(se, "distinguishedName").unwrap_or_default();
    let uac = get_attr_int(se, "userAccountControl").unwrap_or(0);
    let is_deleted = get_attr_bool(se, "isDeleted").unwrap_or(false);

    let enabled = !((uac & 2) != 0);
    let sensitive = (uac & 0x100000) != 0;
    let dont_req_preauth = (uac & 0x400000) != 0;
    let password_not_reqd = (uac & 0x20) != 0;
    let unconstrained_delegation = (uac & 0x80000) != 0;
    let pwd_never_expires = (uac & 0x10000) != 0;

    let name = format!("{}@{}", sam_name.to_uppercase(), domain);

    let has_spn = !get_attr_multi(se, "servicePrincipalName").is_empty();
    let trusted_to_auth = (uac & 0x1000000) != 0;

    // MSA/GMSA detection from objectClass
    let object_classes = get_attr_multi(se, "objectClass");
    let is_msa = object_classes.iter().any(|c| c.eq_ignore_ascii_case("msDS-ManagedServiceAccount"));
    let is_gmsa = object_classes.iter().any(|c| c.eq_ignore_ascii_case("msDS-GroupManagedServiceAccount"));

    let mut props = UserProperties {
        domain: Some(domain.to_string()),
        name: Some(name),
        distinguished_name: Some(dn.clone()),
        domain_sid: Some(domain_sid.to_string()),
        sam_account_name: Some(sam_name.clone()),
        high_value: Some(false),
        enabled: Some(enabled),
        is_deleted: Some(is_deleted),
        user_account_control: Some(uac),
        sensitive: Some(sensitive),
        dont_req_preauth: Some(dont_req_preauth),
        password_not_reqd: Some(password_not_reqd),
        unconstrained_delegation: Some(unconstrained_delegation),
        pwd_never_expires: Some(pwd_never_expires),
        has_spn: Some(has_spn),
        trusted_to_auth: Some(trusted_to_auth),
        msa: Some(is_msa),
        gmsa: Some(is_gmsa),
        ..Default::default()
    };

    if methods.contains(CollectionMethod::ObjectProps) {
        props.pwd_last_set = get_attr_int(se, "pwdLastSet").and_then(filetime_to_unix);
        props.last_logon = get_attr_int(se, "lastLogon").and_then(filetime_to_unix);
        props.last_logon_timestamp = get_attr_int(se, "lastLogonTimestamp").and_then(filetime_to_unix);
        props.admin_count = get_attr_bool(se, "adminCount");
        props.description = get_attr(se, "description");
        props.display_name = get_attr(se, "displayName");
        props.email = get_attr(se, "mail");
        props.title = get_attr(se, "title");
        props.home_directory = get_attr(se, "homeDirectory");
        props.service_principal_names = Some(get_attr_multi(se, "servicePrincipalName"));
        props.sid_history = Some(get_attr_multi(se, "sIDHistory"));
        props.when_created = get_attr(se, "whenCreated").and_then(|s| parse_timestamp(&s));
    }

    // Primary group
    let primary_group_sid = get_attr_int(se, "primaryGroupID")
        .map(|rid| format!("{}-{}", domain_sid, rid));

    // Delegation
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

    UserObject {
        object_identifier: sid,
        properties: props,
        primary_group_sid,
        allowed_to_delegate,
        has_sid_history: None,
        spn_targets: None,
        aces,
        is_deleted,
        is_acl_protected,
        ..Default::default()
    }
}
