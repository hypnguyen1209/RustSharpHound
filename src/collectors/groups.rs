use crate::acl::parser::{parse_security_descriptor, SimplePrincipalResolver};
use crate::ldap::client::*;
use crate::ldap::obfuscator::filter_groups;
use crate::ldap::SearchEntry;
use crate::types::*;

pub struct GroupCollector;

impl GroupCollector {
    pub async fn collect(
        client: &mut LdapClient,
        resolver: &SimplePrincipalResolver,
        methods: CollectionMethod,
    ) -> Result<Vec<GroupObject>, Box<dyn std::error::Error>> {
        let filter = filter_groups(false);
        let attrs = build_group_attrs(methods);

        let entries = client.paged_search(&filter, &attrs).await?;
        log::info!("Collected {} group entries", entries.len());

        let domain = client.domain().to_uppercase();
        let domain_sid = client.domain_sid().to_string();

        let mut groups = Vec::new();
        for entry in entries {
            let group = parse_group(&entry, &domain, &domain_sid, resolver, methods);
            groups.push(group);
        }

        Ok(groups)
    }
}

fn build_group_attrs(methods: CollectionMethod) -> Vec<&'static str> {
    let mut attrs = vec![
        "objectSid", "objectGUID", "distinguishedName", "sAMAccountName",
        "sAMAccountType", "member", "isDeleted",
    ];

    if methods.contains(CollectionMethod::ObjectProps) {
        attrs.extend_from_slice(&[
            "adminCount", "description", "whenCreated",
        ]);
    }

    if methods.contains(CollectionMethod::ACL) {
        attrs.push("nTSecurityDescriptor");
    }

    attrs
}

fn parse_group(
    se: &SearchEntry,
    domain: &str,
    domain_sid: &str,
    resolver: &SimplePrincipalResolver,
    methods: CollectionMethod,
) -> GroupObject {
    let sid = get_attr(se, "objectSid")
        .map(|s| parse_sid(s.as_bytes()))
        .unwrap_or_default();

    let sam_name = get_attr(se, "sAMAccountName").unwrap_or_default();
    let dn = get_attr(se, "distinguishedName").unwrap_or_default();
    let is_deleted = get_attr_bool(se, "isDeleted").unwrap_or(false);

    let name = format!("{}@{}", sam_name.to_uppercase(), domain);

    let mut props = GroupProperties {
        domain: Some(domain.to_string()),
        name: Some(name),
        distinguished_name: Some(dn),
        domain_sid: Some(domain_sid.to_string()),
        sam_account_name: Some(sam_name.clone()),
        high_value: Some(false),
        is_deleted: Some(is_deleted),
        ..Default::default()
    };

    if methods.contains(CollectionMethod::ObjectProps) {
        props.admin_count = get_attr_bool(se, "adminCount");
        props.description = get_attr(se, "description");
        props.when_created = get_attr(se, "whenCreated").and_then(|s| parse_timestamp(&s));
    }

    // Parse members
    let members = parse_group_members(se);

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

    GroupObject {
        object_identifier: sid,
        properties: props,
        members: Some(members),
        aces,
        is_deleted,
        is_acl_protected,
        contained_by: None,
    }
}

/// Parse group member DNs into TypedPrincipals
/// Each member DN needs to be resolved to a SID + type
fn parse_group_members(se: &SearchEntry) -> Vec<TypedPrincipal> {
    let member_dns = get_attr_multi(se, "member");
    member_dns
        .iter()
        .map(|dn| {
            // Try to determine type from DN components
            let object_type = if dn.contains("OU=") || dn.contains("CN=Users") {
                "Group".to_string()
            } else if dn.contains("CN=Computers") {
                "Computer".to_string()
            } else {
                "Unknown".to_string()
            };

            TypedPrincipal {
                object_identifier: dn.clone(),
                object_type,
            }
        })
        .collect()
}
