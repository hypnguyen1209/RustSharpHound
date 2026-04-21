use crate::acl::parser::{parse_security_descriptor, SimplePrincipalResolver};
use crate::ldap::client::*;
use crate::ldap::obfuscator::filter_ous;
use crate::ldap::SearchEntry;
use crate::types::*;

pub struct OUCollector;

impl OUCollector {
    pub async fn collect(
        client: &mut LdapClient,
        resolver: &SimplePrincipalResolver,
        methods: CollectionMethod,
    ) -> Result<Vec<OUObject>, Box<dyn std::error::Error>> {
        let filter = filter_ous(false);
        let attrs = build_ou_attrs(methods);

        let entries = client.paged_search(&filter, &attrs).await?;
        log::info!("Collected {} OU entries", entries.len());

        let domain = client.domain().to_uppercase();
        let domain_sid = client.domain_sid().to_string();

        let mut ous = Vec::new();
        for entry in entries {
            let ou = parse_ou(&entry, &domain, &domain_sid, resolver, methods);
            ous.push(ou);
        }

        Ok(ous)
    }
}

fn build_ou_attrs(methods: CollectionMethod) -> Vec<&'static str> {
    let mut attrs = vec![
        "objectGUID", "distinguishedName", "name",
        "description", "isDeleted", "gPLink", "gPOptions",
    ];

    if methods.contains(CollectionMethod::ObjectProps) {
        attrs.extend_from_slice(&["whenCreated"]);
    }

    if methods.contains(CollectionMethod::ACL) {
        attrs.push("nTSecurityDescriptor");
    }

    attrs
}

fn parse_ou(
    se: &SearchEntry,
    domain: &str,
    domain_sid: &str,
    resolver: &SimplePrincipalResolver,
    methods: CollectionMethod,
) -> OUObject {
    let guid = get_attr(se, "objectGUID")
        .map(|s| parse_guid(s.as_bytes()))
        .unwrap_or_default();

    let dn = get_attr(se, "distinguishedName").unwrap_or_default();
    let name_attr = get_attr(se, "name").unwrap_or_default();
    let is_deleted = get_attr_bool(se, "isDeleted").unwrap_or(false);

    // BlocksInheritance from gPOptions (bit 1)
    let gp_options = get_attr_int(se, "gPOptions").unwrap_or(0);
    let blocks_inheritance = (gp_options & 1) != 0;

    let name = format!("{}@{}", name_attr.to_uppercase(), domain);

    let props = OUProperties {
        domain: Some(domain.to_string()),
        name: Some(name),
        distinguished_name: Some(dn.clone()),
        domain_sid: Some(domain_sid.to_string()),
        high_value: Some(false),
        description: get_attr(se, "description"),
        when_created: get_attr(se, "whenCreated").and_then(|s| parse_timestamp(&s)),
        blocks_inheritance: Some(blocks_inheritance),
        is_deleted: Some(is_deleted),
        ..Default::default()
    };

    // Parse GP Links
    let links = get_attr(se, "gPLink")
        .map(|gplink| super::parse_gplinks(&gplink));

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

    OUObject {
        object_identifier: guid,
        properties: props,
        links,
        child_objects: None,
        gpo_changes: None,
        aces,
        is_deleted,
        is_acl_protected,
        contained_by: None,
    }
}
