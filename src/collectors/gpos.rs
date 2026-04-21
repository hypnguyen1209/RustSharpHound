use crate::acl::parser::{parse_security_descriptor, SimplePrincipalResolver};
use crate::ldap::client::*;
use crate::ldap::obfuscator::filter_gpos;
use crate::ldap::SearchEntry;
use crate::types::*;

pub struct GPOCollector;

impl GPOCollector {
    pub async fn collect(
        client: &mut LdapClient,
        resolver: &SimplePrincipalResolver,
        methods: CollectionMethod,
    ) -> Result<Vec<GPOObject>, Box<dyn std::error::Error>> {
        let filter = filter_gpos(false);
        let attrs = build_gpo_attrs(methods);

        let entries = client.paged_search(&filter, &attrs).await?;
        log::info!("Collected {} GPO entries", entries.len());

        let domain = client.domain().to_uppercase();
        let domain_sid = client.domain_sid().to_string();

        let mut gpos = Vec::new();
        for entry in entries {
            let gpo = parse_gpo(&entry, &domain, &domain_sid, resolver, methods);
            gpos.push(gpo);
        }

        Ok(gpos)
    }
}

fn build_gpo_attrs(methods: CollectionMethod) -> Vec<&'static str> {
    let mut attrs = vec![
        "objectGUID", "distinguishedName", "displayName",
        "name", "isDeleted", "gPCFileSysPath", "description", "flags",
    ];

    if methods.contains(CollectionMethod::ObjectProps) {
        attrs.extend_from_slice(&["whenCreated"]);
    }

    if methods.contains(CollectionMethod::ACL) {
        attrs.push("nTSecurityDescriptor");
    }

    attrs
}

fn parse_gpo(
    se: &SearchEntry,
    domain: &str,
    domain_sid: &str,
    resolver: &SimplePrincipalResolver,
    methods: CollectionMethod,
) -> GPOObject {
    let guid = get_attr(se, "objectGUID")
        .map(|s| parse_guid(s.as_bytes()))
        .or_else(|| get_attr(se, "name"))
        .unwrap_or_default();

    let dn = get_attr(se, "distinguishedName").unwrap_or_default();
    let display_name = get_attr(se, "displayName").unwrap_or_default();
    let is_deleted = get_attr_bool(se, "isDeleted").unwrap_or(false);
    let gpc_path = get_attr(se, "gPCFileSysPath");

    let name = format!("{}@{}", display_name.to_uppercase(), domain);

    // GPO status from flags attribute
    let gpo_flags = get_attr_int(se, "flags").unwrap_or(0);
    let gpo_status = match gpo_flags {
        0 => "ENABLED".to_string(),
        1 => "COMPUTER_SETTINGS_DISABLED".to_string(),
        2 => "USER_SETTINGS_DISABLED".to_string(),
        3 => "ALL_SETTINGS_DISABLED".to_string(),
        _ => format!("UNKNOWN({})", gpo_flags),
    };

    let props = GPOProperties {
        domain: Some(domain.to_string()),
        name: Some(name),
        distinguished_name: Some(dn),
        domain_sid: Some(domain_sid.to_string()),
        high_value: Some(false),
        description: get_attr(se, "description"),
        gpc_path,
        when_created: get_attr(se, "whenCreated").and_then(|s| parse_timestamp(&s)),
        is_deleted: Some(is_deleted),
        gpo_status: Some(gpo_status),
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

    GPOObject {
        object_identifier: guid,
        properties: props,
        aces,
        is_deleted,
        is_acl_protected,
        contained_by: None,
    }
}
