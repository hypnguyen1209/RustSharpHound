pub mod users;
pub mod groups;
pub mod computers;
pub mod domains;
pub mod gpos;
pub mod ous;
pub mod containers;

use crate::acl::parser::SimplePrincipalResolver;
use crate::types::*;

pub struct CollectionResult {
    pub users: Vec<UserObject>,
    pub groups: Vec<GroupObject>,
    pub computers: Vec<ComputerObject>,
    pub domains: Vec<DomainObject>,
    pub gpos: Vec<GPOObject>,
    pub ous: Vec<OUObject>,
    pub containers: Vec<ContainerObject>,
}

impl CollectionResult {
    pub fn new() -> Self {
        Self {
            users: Vec::new(),
            groups: Vec::new(),
            computers: Vec::new(),
            domains: Vec::new(),
            gpos: Vec::new(),
            ous: Vec::new(),
            containers: Vec::new(),
        }
    }
}

/// Build principal resolver from collected data
#[allow(dead_code)]
pub fn build_resolver(result: &CollectionResult) -> SimplePrincipalResolver {
    let mut resolver = SimplePrincipalResolver::new();

    for user in &result.users {
        let name = user.properties.name.clone().unwrap_or_default();
        resolver.add(&user.object_identifier, &name, "User");
    }

    for group in &result.groups {
        let name = group.properties.name.clone().unwrap_or_default();
        resolver.add(&group.object_identifier, &name, "Group");
    }

    for computer in &result.computers {
        let name = computer.properties.name.clone().unwrap_or_default();
        resolver.add(&computer.object_identifier, &name, "Computer");
    }

    for domain in &result.domains {
        let name = domain.properties.name.clone().unwrap_or_default();
        resolver.add(&domain.object_identifier, &name, "Domain");
    }

    resolver
}
