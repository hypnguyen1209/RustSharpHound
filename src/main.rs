mod cli;
mod types;
mod ldap;
mod collectors;
mod acl;
mod output;
mod query;

use clap::Parser;

use cli::Args;
use collectors::*;
use ldap::LdapClient;
use output::OutputWriter;
use types::CollectionMethod;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    // Initialize logging
    if args.verbose {
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("debug")).init();
    } else {
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();
    }
    println!("  BloodHound AD Collector (Rust) v{}", env!("CARGO_PKG_VERSION"));
    println!("  LDAP Query Obfuscation: {}", if args.no_obfuscation { "DISABLED" } else { "ENABLED" });
    println!();

    // ── Handle --query list: print available queries and exit ──
    if args.query.as_deref() == Some("list") {
        query::print_query_list();
        return Ok(());
    }

    // ── Handle offline query mode: --query <id> --query-dir <path> ──
    if let Some(query_id) = &args.query {
        if let Some(query_dir) = &args.query_dir {
            println!("[*] Loading data from: {}", query_dir);
            let data = query::QueryData::load_from_dir(std::path::Path::new(query_dir))?;
            println!("[+] Loaded: {} users, {} groups, {} computers, {} domains",
                data.users.len(), data.groups.len(), data.computers.len(), data.domains.len());

            if query_id == "all" {
                for q in query::list_queries() {
                    let rows = query::run_query(q.id, &data);
                    query::print_results(q.name, &rows);
                }
            } else {
                let queries = query::list_queries();
                let q = queries.iter().find(|q| q.id == query_id)
                    .ok_or_else(|| format!("Unknown query: {}. Use --query list to see available queries.", query_id))?;
                let rows = query::run_query(query_id, &data);
                query::print_results(q.name, &rows);
            }
            return Ok(());
        }
    }

    // ── Handle offline --query-dir without --query: error ──
    if args.query_dir.is_some() && args.query.is_none() {
        eprintln!("[-] --query-dir requires --query <id>. Use --query list to see available queries.");
        return Ok(());
    }

    let methods = args.resolve_collection_methods();
    println!("  Collection Methods: {:#?}", methods);
    println!();

    // Connect to LDAP
    println!("[*] Connecting to LDAP server...");
    let mut client = LdapClient::connect(&args).await?;
    println!("[+] Connected to {} (Domain: {})", args.ldap_url(), client.domain());
    println!("[+] Domain SID: {}", client.domain_sid());

    // ── Dump Names Mode: query all sAMAccountName and exit ──
    if args.dump_names {
        use ldap::obfuscator::filter_all_samaccountname;
        use ldap::client::get_attr;

        let filter = filter_all_samaccountname(false);
        if args.verbose {
            println!("[DEBUG] LDAP Filter: {}", filter);
        }

        println!("[*] Querying all sAMAccountName...");
        let entries = client.paged_search(&filter, &["samaccountname", "samaccounttype", "objectclass"]).await?;

        let mut users = Vec::new();
        let mut computers = Vec::new();
        let mut groups = Vec::new();
        let mut other = Vec::new();

        for entry in &entries {
            let name = get_attr(entry, "samaccountname").unwrap_or_default();
            let sat = get_attr(entry, "samaccounttype")
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0);

            match sat {
                805306368 | 805306370 => users.push(name),
                805306369 => computers.push(name),
                268435456 | 268435457 | 536870912 | 536870913 => groups.push(name),
                _ => other.push(name),
            }
        }

        println!();
        println!("══════════════════════════════════════════════");
        println!("  sAMAccountName Dump — {} total objects", entries.len());
        println!("══════════════════════════════════════════════");
        println!();

        users.sort();
        computers.sort();
        groups.sort();
        other.sort();

        println!("── Users ({} ──", users.len());
        for name in &users { println!("  {}", name); }

        println!();
        println!("── Computers ({}) ──", computers.len());
        for name in &computers { println!("  {}", name); }

        println!();
        println!("── Groups ({}) ──", groups.len());
        for name in &groups { println!("  {}", name); }

        if !other.is_empty() {
            println!();
            println!("── Other ({}) ──", other.len());
            for name in &other { println!("  {}", name); }
        }

        println!();
        println!("[+] Dump complete: {} users, {} computers, {} groups, {} other",
            users.len(), computers.len(), groups.len(), other.len());

        client.disconnect().await?;
        return Ok(());
    }

    // ══════════════════════════════════════════════════════
    // Build GUID cache from Schema NC for ACL resolution
    // ══════════════════════════════════════════════════════
    println!("[*] Building Schema GUID cache...");
    let mut guid_cache = acl::parser::GuidCache::new();
    guid_cache.build_from_schema(&mut client).await;
    println!("[+] GUID cache: {} entries", guid_cache.len());
    let _guid_cache = guid_cache; // Available for future ACL resolution enhancement

    // ══════════════════════════════════════════════════════
    // Pass 1: Collect raw objects (resolver is empty)
    // ══════════════════════════════════════════════════════
    let mut result = CollectionResult::new();
    let empty_resolver = acl::parser::SimplePrincipalResolver::new();

    println!("[*] Collecting domain objects...");
    match domains::DomainCollector::collect(&mut client, &empty_resolver, methods).await {
        Ok(data) => {
            println!("[+] Collected {} domains", data.len());
            result.domains = data;
        }
        Err(e) => println!("[-] Domain collection error: {}", e),
    }

    println!("[*] Collecting user objects...");
    match users::UserCollector::collect(&mut client, &empty_resolver, methods).await {
        Ok(data) => {
            println!("[+] Collected {} users", data.len());
            result.users = data;
        }
        Err(e) => println!("[-] User collection error: {}", e),
    }

    println!("[*] Collecting group objects...");
    match groups::GroupCollector::collect(&mut client, &empty_resolver, methods).await {
        Ok(data) => {
            println!("[+] Collected {} groups", data.len());
            result.groups = data;
        }
        Err(e) => println!("[-] Group collection error: {}", e),
    }

    println!("[*] Collecting computer objects...");
    match computers::ComputerCollector::collect(&mut client, &empty_resolver, methods).await {
        Ok(data) => {
            println!("[+] Collected {} computers", data.len());
            result.computers = data;
        }
        Err(e) => println!("[-] Computer collection error: {}", e),
    }

    println!("[*] Collecting GPO objects...");
    match gpos::GPOCollector::collect(&mut client, &empty_resolver, methods).await {
        Ok(data) => {
            println!("[+] Collected {} GPOs", data.len());
            result.gpos = data;
        }
        Err(e) => println!("[-] GPO collection error: {}", e),
    }

    println!("[*] Collecting OU objects...");
    match ous::OUCollector::collect(&mut client, &empty_resolver, methods).await {
        Ok(data) => {
            println!("[+] Collected {} OUs", data.len());
            result.ous = data;
        }
        Err(e) => println!("[-] OU collection error: {}", e),
    }

    println!("[*] Collecting container objects...");
    match containers::ContainerCollector::collect(&mut client, &empty_resolver, methods).await {
        Ok(data) => {
            println!("[+] Collected {} containers", data.len());
            result.containers = data;
        }
        Err(e) => println!("[-] Container collection error: {}", e),
    }

    println!("[*] Collecting certificate objects...");
    match certificates::CertCollector::collect(&mut client, &empty_resolver, methods).await {
        Ok(data) => {
            println!("[+] Collected {} Root CAs, {} Enterprise CAs, {} NTAuthStores, {} CertTemplates, {} IssuancePolicies, {} AIACAs",
                data.root_cas.len(), data.enterprise_cas.len(), data.nt_auth_stores.len(),
                data.cert_templates.len(), data.issuance_policies.len(), data.aiacas.len());
            result.root_cas = data.root_cas;
            result.enterprise_cas = data.enterprise_cas;
            result.nt_auth_stores = data.nt_auth_stores;
            result.cert_templates = data.cert_templates;
            result.issuance_policies = data.issuance_policies;
            result.aiacas = data.aiacas;
        }
        Err(e) => println!("[-] Certificate collection error: {}", e),
    }

    // ══════════════════════════════════════════════════════
    // Pass 2: Build resolver and fix cross-references
    // Done BEFORE computer enumeration so LDAP can be closed early
    // ══════════════════════════════════════════════════════
    println!();
    println!("[*] Resolving cross-references (Pass 2)...");

    let dn_resolver = build_dn_resolver(&result);

    resolve_group_members(&mut result, &dn_resolver);
    resolve_aces(&mut result, &dn_resolver);
    resolve_contained_by(&mut result, &dn_resolver);
    resolve_child_objects(&mut result, &dn_resolver);
    resolve_spn_targets(&mut result, &dn_resolver);
    resolve_sid_history(&mut result, &dn_resolver);
    resolve_allowed_to_act(&mut result, &dn_resolver);
    resolve_gpo_changes(&mut result, &dn_resolver);
    resolve_dc_registry(&mut result, &dn_resolver);
    resolve_high_value(&mut result);

    println!("[+] Cross-reference resolution complete");

    // Close LDAP connection early — no more LDAP queries needed
    client.disconnect().await?;
    println!("[+] LDAP connection closed");

    // ══════════════════════════════════════════════════════
    // Computer Enumeration (Sessions, Local Groups, Port Scan)
    // Only runs when -c All or specific computer methods are set
    // Runs AFTER LDAP disconnect to avoid connection timeout
    // ══════════════════════════════════════════════════════
    let needs_computer_enum = methods.contains(CollectionMethod::Session)
        || methods.contains(CollectionMethod::LoggedOn)
        || methods.contains(CollectionMethod::LocalAdmin)
        || methods.contains(CollectionMethod::RDP)
        || methods.contains(CollectionMethod::DCOM)
        || methods.contains(CollectionMethod::PSRemote);

    if needs_computer_enum && !result.computers.is_empty() {
        println!();
        computer_enum::ComputerEnumerator::enumerate(
            &mut result.computers, methods, &args,
        ).await;
    }

    // Write output
    println!();
    println!("[*] Writing output...");
    let writer = OutputWriter::new(
        &args.output_directory,
        args.no_zip,
        args.zip_password.clone(),
        args.pretty_print,
    );

    let files = writer.write_all(&result, methods)?;

    println!();
    println!("[+] Output written:");
    for file in &files {
        println!("    - {}", file.display());
    }

    // Summary
    println!();
    println!("[+] Collection complete:");
    println!("    Users:              {}", result.users.len());
    println!("    Groups:             {}", result.groups.len());
    println!("    Computers:          {}", result.computers.len());
    println!("    Domains:            {}", result.domains.len());
    println!("    GPOs:               {}", result.gpos.len());
    println!("    OUs:                {}", result.ous.len());
    println!("    Containers:         {}", result.containers.len());
    println!("    Root CAs:           {}", result.root_cas.len());
    println!("    Enterprise CAs:     {}", result.enterprise_cas.len());
    println!("    NTAuthStores:       {}", result.nt_auth_stores.len());
    println!("    Cert Templates:     {}", result.cert_templates.len());
    println!("    Issuance Policies:  {}", result.issuance_policies.len());
    println!("    AIACAs:             {}", result.aiacas.len());

    // ── Post-collection query mode ──
    if let Some(query_id) = &args.query {
        let qdata = query::QueryData::from_result(&result);
        if query_id == "all" {
            for q in query::list_queries() {
                let rows = query::run_query(q.id, &qdata);
                query::print_results(q.name, &rows);
            }
        } else {
            let queries = query::list_queries();
            if let Some(q) = queries.iter().find(|q| q.id == query_id) {
                let rows = query::run_query(query_id, &qdata);
                query::print_results(q.name, &rows);
            } else {
                eprintln!("[-] Unknown query: {}. Use --query list to see available queries.", query_id);
            }
        }
    } else if args.query_all {
        let qdata = query::QueryData::from_result(&result);
        for q in query::list_queries() {
            let rows = query::run_query(q.id, &qdata);
            query::print_results(q.name, &rows);
        }
    }

    Ok(())
}
