use crate::acl::parser::{parse_security_descriptor, SimplePrincipalResolver};
use crate::ldap::client::*;
use crate::ldap::obfuscator::filter_containers;
use crate::ldap::SearchEntry;
use crate::types::*;

pub struct ContainerCollector;

impl ContainerCollector {
    pub async fn collect(
        client: &mut LdapClient,
        resolver: &SimplePrincipalResolver,
        methods: CollectionMethod,
    ) -> Result<Vec<ContainerObject>, Box<dyn std::error::Error>> {
        let filter = filter_containers(false);
        let attrs = build_container_attrs(methods);

        let entries = client.paged_search(&filter, &attrs).await?;
        log::info!("Collected {} container entries", entries.len());

        let domain = client.domain().to_uppercase();
        let domain_sid = client.domain_sid().to_string();

        let mut containers = Vec::new();
        for entry in entries {
            let container = parse_container(&entry, &domain, &domain_sid, resolver, methods);
            containers.push(container);
        }

        Ok(containers)
    }
}

fn build_container_attrs(methods: CollectionMethod) -> Vec<&'static str> {
    let mut attrs = vec![
        "objectGUID", "distinguishedName", "name", "isDeleted",
        "description", "whenCreated",
    ];

    if methods.contains(CollectionMethod::ACL) {
        attrs.push("nTSecurityDescriptor");
    }

    attrs
}

fn parse_container(
    se: &SearchEntry,
    domain: &str,
    domain_sid: &str,
    resolver: &SimplePrincipalResolver,
    methods: CollectionMethod,
) -> ContainerObject {
    let guid = get_attr(se, "objectGUID")
        .map(|s| parse_guid(s.as_bytes()))
        .unwrap_or_default();

    let dn = get_attr(se, "distinguishedName").unwrap_or_default();
    let name_attr = get_attr(se, "name").unwrap_or_default();
    let is_deleted = get_attr_bool(se, "isDeleted").unwrap_or(false);

    let name = format!("{}@{}", name_attr.to_uppercase(), domain);

    let props = ContainerProperties {
        domain: Some(domain.to_string()),
        name: Some(name),
        distinguished_name: Some(dn),
        domain_sid: Some(domain_sid.to_string()),
        high_value: Some(false),
        description: get_attr(se, "description"),
        when_created: get_attr(se, "whenCreated").and_then(|s| parse_timestamp(&s)),
        blocks_inheritance: None,
        is_acl_protected_prop: None,
        is_deleted: Some(is_deleted),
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

    ContainerObject {
        object_identifier: guid,
        properties: props,
        child_objects: None,
        aces,
        is_deleted,
        is_acl_protected,
        contained_by: None,
    }
}
