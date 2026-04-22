use clap::Parser;
use crate::types::CollectionMethod;

#[derive(Parser, Debug)]
#[command(
    name = "RustSharpHound",
    version,
    about = "BloodHound AD Collector (Rust) with LDAP query obfuscation",
    help_template = "{about}\n\nVersion: {version}\n\n{usage-heading} {usage}\n\n{all-args}{after-help}"
)]
pub struct Args {
    // ── Collection Options ──

    #[arg(short = 'c', long = "collectionmethods", default_value = "DCOnly",
          value_name = "METHODS",
          help = "Collection Methods: Container, Group, LocalGroup, GPOLocalGroup, \
                 Session, LoggedOn, ObjectProps, ACL, ComputerOnly, Trusts, Default, \
                 RDP, DCOM, DCOnly, UserRights, SPNTargets, All")]
    pub collection_method: String,

    #[arg(short = 'd', long = "domain", help = "Specify domain to enumerate")]
    pub domain: Option<String>,

    #[arg(short = 's', long = "searchforest", default_value = "false",
          help = "Search all available domains in the forest")]
    pub search_forest: bool,

    #[arg(long = "stealth", help = "Stealth Collection (Prefer DCOnly whenever possible!)")]
    pub stealth: bool,

    #[arg(short = 'f', help = "Add an LDAP filter to the pregenerated filter")]
    pub ldap_filter: Option<String>,

    #[arg(long = "distinguishedname",
          help = "Base DistinguishedName to start the LDAP search at")]
    pub distinguished_name: Option<String>,

    #[arg(long = "computerfile",
          help = "Path to file containing computer names to enumerate")]
    pub computer_file: Option<String>,

    // ── Output Options ──

    #[arg(long = "outputdirectory", short = 'o', default_value = ".",
          help = "Directory to output file to")]
    pub output_directory: String,

    #[arg(long = "outputprefix",
          help = "String to prepend to output file names")]
    pub output_prefix: Option<String>,

    #[arg(long = "randomfilenames", default_value = "false",
          help = "Use random filenames for output")]
    pub random_filenames: bool,

    #[arg(long = "nozip", default_value = "false",
          help = "Don't zip files")]
    pub no_zip: bool,

    #[arg(long = "zipfilename",
          help = "Filename for the zip")]
    pub zip_filename: Option<String>,

    #[arg(long = "zippassword",
          help = "Password protects the zip with the specified password")]
    pub zip_password: Option<String>,

    #[arg(long = "prettyprint", default_value = "false",
          help = "Pretty print JSON")]
    pub pretty_print: bool,

    #[arg(long = "trackcomputercalls", default_value = "false",
          help = "Adds a CSV tracking requests to computers")]
    pub track_computer_calls: bool,

    // ── Cache Options ──

    #[arg(long = "cachename",
          help = "Filename for cache (Defaults to a machine specific identifier)")]
    pub cache_name: Option<String>,

    #[arg(long = "memcache",
          help = "Keep cache in memory and don't write to disk")]
    pub mem_cache: bool,

    #[arg(long = "rebuildcache", default_value = "false",
          help = "Rebuild cache and remove all entries")]
    pub rebuild_cache: bool,

    // ── LDAP Connection Options ──

    #[arg(long = "ldapusername", help = "Username for LDAP authentication")]
    pub ldap_username: Option<String>,

    #[arg(long = "ldappassword", help = "Password for LDAP authentication")]
    pub ldap_password: Option<String>,

    #[arg(long = "domaincontroller",
          help = "Override domain controller to pull LDAP from")]
    pub domain_controller: Option<String>,

    #[arg(long = "ldapport", default_value = "0",
          help = "Override port for LDAP (0 = auto: 389/636)")]
    pub ldap_port: u16,

    #[arg(long = "secureldap", default_value = "false",
          help = "Connect to LDAP SSL instead of regular LDAP")]
    pub secure_ldap: bool,

    #[arg(long = "disablecertverification", default_value = "false",
          help = "Disable certificate verification for secure LDAP")]
    pub disable_cert_verification: bool,

    #[arg(long = "disablesigning", default_value = "false",
          help = "Disables Kerberos Signing/Sealing")]
    pub disable_signing: bool,

    // ── Computer Enumeration Options ──

    #[arg(long = "skipportcheck", default_value = "false",
          help = "Skip checking if 445 is open")]
    pub skip_port_check: bool,

    #[arg(long = "portchecktimeout", default_value = "500",
          help = "Timeout for port checks in milliseconds")]
    pub port_check_timeout: u64,

    #[arg(long = "skippasswordcheck", default_value = "false",
          help = "Skip PwdLastSet age check when checking computers")]
    pub skip_password_check: bool,

    #[arg(long = "excludedcs", default_value = "false",
          help = "Exclude domain controllers from session/localgroup enumeration")]
    pub exclude_dcs: bool,

    #[arg(long = "throttle",
          help = "Add a delay after computer requests in milliseconds")]
    pub throttle: Option<u64>,

    #[arg(long = "jitter",
          help = "Add jitter to throttle (percent 0-100)")]
    pub jitter: Option<u8>,

    #[arg(long = "threads", default_value = "50",
          help = "Number of threads to run enumeration with")]
    pub threads: usize,

    #[arg(long = "skipregistryloggedon", default_value = "false",
          help = "Skip registry session enumeration")]
    pub skip_registry_logged_on: bool,

    #[arg(long = "overrideusername",
          help = "Override the username to filter for NetSessionEnum")]
    pub override_username: Option<String>,

    #[arg(long = "realdnsname",
          help = "Override DNS suffix for API calls")]
    pub real_dns_name: Option<String>,

    #[arg(long = "collectallproperties", default_value = "false",
          help = "Collect all LDAP properties from objects")]
    pub collect_all_properties: bool,

    // ── Loop Options ──

    #[arg(short = 'l', long = "Loop", default_value = "false",
          help = "Loop computer collection")]
    pub loop_collection: bool,

    #[arg(long = "loopduration",
          help = "Loop duration (hh:mm:ss - 05:00:00 is 5 hours, default: 2 hrs)")]
    pub loop_duration: Option<String>,

    #[arg(long = "loopinterval",
          help = "Add delay between loops (hh:mm:ss - 00:03:00 is 3 minutes)")]
    pub loop_interval: Option<String>,

    #[arg(long = "statusinterval", default_value = "30000",
          help = "Interval in which to display status in milliseconds")]
    pub status_interval: u64,

    // ── Local Admin Options ──

    #[arg(long = "localadminsessionenum", default_value = "false",
          help = "Use a dedicated LOCAL user for session enumeration")]
    pub local_admin_session_enum: bool,

    #[arg(long = "localadminusername",
          help = "Username of the local admin for session enumeration")]
    pub local_admin_username: Option<String>,

    #[arg(long = "localadminpassword",
          help = "Password of the local admin for session enumeration")]
    pub local_admin_password: Option<String>,

    // ── RustSharpHound Custom Options ──

    #[arg(long = "no-obfuscation", default_value = "false",
          help = "Disable LDAP filter obfuscation")]
    pub no_obfuscation: bool,

    #[arg(long = "dumpnames", default_value = "false",
          help = "Query and dump all sAMAccountName values from domain")]
    pub dump_names: bool,

    #[arg(long = "ldapquery", default_value = "false",
          help = "Print the LDAP query filter after each search")]
    pub show_ldap_query: bool,

    // ── Query Options ──

    #[arg(long = "query",
          help = "Run a prebuilt query against collected data (use --query list to see all)")]
    pub query: Option<String>,

    #[arg(long = "query-dir",
          help = "Directory containing BloodHound JSON files to query (offline mode)")]
    pub query_dir: Option<String>,

    #[arg(long = "query-all", default_value = "false",
          help = "Run all prebuilt queries after collection")]
    pub query_all: bool,

    // ── Verbose ──

    #[arg(short = 'v', long = "verbose", default_value = "false",
          help = "Enable verbose output")]
    pub verbose: bool,
}

impl Args {
    pub fn resolve_collection_methods(&self) -> CollectionMethod {
        let mut methods = CollectionMethod::empty();

        for part in self.collection_method.split(',') {
            match part.trim().to_lowercase().as_str() {
                "group" => methods |= CollectionMethod::Group,
                "localadmin" | "localgroup" | "local_admin" | "local_group" => methods |= CollectionMethod::LocalAdmin,
                "gpolocalgroup" | "gpologcalgroup" | "gpologocalgroup" => methods |= CollectionMethod::GPOLocalGroup,
                "session" => methods |= CollectionMethod::Session,
                "loggedon" | "logged_on" => methods |= CollectionMethod::LoggedOn,
                "trusts" => methods |= CollectionMethod::Trusts,
                "acl" => methods |= CollectionMethod::ACL,
                "container" => methods |= CollectionMethod::Container,
                "rdp" => methods |= CollectionMethod::RDP,
                "objectprops" | "object_props" => methods |= CollectionMethod::ObjectProps,
                "spntargets" | "spn_targets" => methods |= CollectionMethod::SPNTargets,
                "psremote" => methods |= CollectionMethod::PSRemote,
                "dcom" => methods |= CollectionMethod::DCOM,
                "userrights" | "user_rights" => methods |= CollectionMethod::UserRights,
                "default" => methods |= CollectionMethod::Default,
                "all" => methods |= CollectionMethod::All,
                "computeronly" | "computer_only" => {
                    methods |= CollectionMethod::LocalAdmin
                        | CollectionMethod::Session
                        | CollectionMethod::RDP
                        | CollectionMethod::DCOM
                        | CollectionMethod::PSRemote
                        | CollectionMethod::UserRights;
                }
                "dconly" | "dc_only" => {
                    methods |= CollectionMethod::Group
                        | CollectionMethod::Trusts
                        | CollectionMethod::ACL
                        | CollectionMethod::Container
                        | CollectionMethod::ObjectProps
                        | CollectionMethod::GPOLocalGroup;
                }
                _ => {
                    log::warn!("Unknown collection method: {}", part.trim());
                }
            }
        }

        if methods.is_empty() {
            methods = CollectionMethod::Default;
        }

        methods
    }

    /// Auto-detect domain from environment (USERDNSDOMAIN or USERDOMAIN)
    pub fn detected_domain() -> Option<String> {
        std::env::var("USERDNSDOMAIN")
            .ok()
            .or_else(|| std::env::var("USERDOMAIN").ok())
    }

    /// Resolve the LDAP server: explicit --domaincontroller, or auto-detected domain
    pub fn ldap_server(&self) -> String {
        if let Some(dc) = &self.domain_controller {
            dc.clone()
        } else if let Some(domain) = &self.domain {
            domain.clone()
        } else {
            Self::detected_domain().unwrap_or_default()
        }
    }

    pub fn ldap_url(&self) -> String {
        let scheme = if self.secure_ldap { "ldaps" } else { "ldap" };
        let server = self.ldap_server();
        let port = if self.ldap_port == 0 {
            if self.secure_ldap { 636 } else { 389 }
        } else {
            self.ldap_port
        };
        format!("{}://{}:{}", scheme, server, port)
    }

    /// Parse duration string (hh:mm:ss) to seconds
    #[allow(dead_code)]
    pub fn parse_duration(s: &str) -> Option<u64> {
        let parts: Vec<&str> = s.split(':').collect();
        match parts.len() {
            1 => parts[0].parse().ok(),
            2 => {
                let hours: u64 = parts[0].parse().ok()?;
                let minutes: u64 = parts[1].parse().ok()?;
                Some(hours * 3600 + minutes * 60)
            }
            3 => {
                let hours: u64 = parts[0].parse().ok()?;
                let minutes: u64 = parts[1].parse().ok()?;
                let seconds: u64 = parts[2].parse().ok()?;
                Some(hours * 3600 + minutes * 60 + seconds)
            }
            _ => None,
        }
    }
}
