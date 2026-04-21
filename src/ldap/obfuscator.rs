use rand::Rng;

// ── OID Map for LDAP Attribute → OID replacement ──
// Only include attributes with verified, unique OIDs that work as LDAP filter attributes.
// objectCategory is EXCLUDED because its OID doesn't work as a filter attribute in AD.
const OID_MAP: &[(&str, &str)] = &[
    ("objectclass",           "2.5.4.0"),
    ("distinguishedname",     "2.5.4.49"),
    ("samaccountname",        "1.2.840.113556.1.4.221"),
    ("useraccountcontrol",    "1.2.840.113556.1.4.11"),
    ("objectsid",             "1.2.840.113556.1.4.16"),
    ("objectguid",            "1.2.840.113556.1.4.14"),
    ("memberof",              "2.5.4.31"),
    ("primarygroupid",        "1.2.840.113556.1.4.211"),
    ("admincount",            "1.2.840.113556.1.4.150"),
    ("description",           "2.5.4.13"),
    ("cn",                    "2.5.4.3"),
    ("dnshostname",           "1.2.840.113556.1.4.220"),
    ("operatingsystem",       "1.2.840.113556.1.4.208"),
    ("pwdlastset",            "1.2.840.113556.1.4.96"),
    ("lastlogon",             "1.2.840.113556.1.4.96"),
    ("lastlogontimestamp",    "1.2.840.113556.1.4.96"),
    ("serviceprincipalname",  "1.2.840.113556.1.4.222"),
];

// Attributes whose values must NOT be hex-encoded (class/category names, DN-based lookups)
const NO_HEX_VALUE_ATTRS: &[&str] = &[
    "objectclass", "2.5.4.0",
    "objectcategory",
];

// Attributes to case-randomize but NOT OID-replace (no valid filter OID)
const CASE_ONLY_ATTRS: &[&str] = &[
    "objectcategory",
    "samaccounttype",
    "flags",
    "gplink",
    "gpoptions",
    "trustattributes",
    "trustdirection",
    "trusttype",
    "securityidentifier",
    "ntsecuritydescriptor",
    "sidhistory",
    "allowedtodelegateto",
    "isdeleted",
    "homedirectory",
    "scriptpath",
    "profilepath",
    "email",
    "title",
    "schemaidguid",
    "displayname",
    "whencreated",
];

// ── Decoy attribute names (from MaLDAPtive corpus) ──
const DECOY_ATTRS: &[&str] = &[
    "musiccause", "allposixissuing", "abjectcotegory",
    "agreementdnbook", "bizqualitykds", "certgroups",
    "hurricaneforce", "glafs", "atioisinwasit",
    "eranin", "treeroot", "shadowbind", "winterpulse",
    "gridlock", "deepstream",
];

// ══════════════════════════════════════════════════════════════
//  Technique 1: OID Replacement (case-preserving)
// ══════════════════════════════════════════════════════════════

#[allow(dead_code)]
fn replace_with_oid(attr: &str) -> String {
    let lower = attr.to_lowercase();
    for (name, oid) in OID_MAP {
        if *name == lower {
            return oid.to_string();
        }
    }
    attr.to_string()
}

/// Replace ALL occurrences of attribute names with OIDs
fn replace_attributes_in_filter(filter: &str) -> String {
    let mut result = filter.to_string();

    for (name, oid) in OID_MAP {
        // Only replace (attr= patterns, skip extensible match (attr: patterns
        let equality_patterns = [
            format!("({}=", name),
            format!("(!{}=", name),
        ];

        for pattern in equality_patterns {
            let lower_pattern = pattern.to_lowercase();

            // Replace ALL occurrences, not just the first
            loop {
                let lower_result = result.to_lowercase();
                if let Some(pos) = lower_result.find(&lower_pattern) {
                    let replacement_prefix = if pattern.starts_with("(!") {
                        format!("(!{}=", oid)
                    } else {
                        format!("({}=", oid)
                    };
                    result = format!(
                        "{}{}{}",
                        &result[..pos],
                        replacement_prefix,
                        &result[pos + pattern.len()..]
                    );
                } else {
                    break;
                }
            }
        }
    }

    result
}

// ══════════════════════════════════════════════════════════════
//  Technique 2: Case Randomization
// ══════════════════════════════════════════════════════════════

fn randomize_case(s: &str) -> String {
    let mut rng = rand::thread_rng();
    s.chars()
        .map(|c| {
            if c.is_alphabetic() && rng.gen_bool(0.5) {
                c.to_uppercase().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// Randomize case of attribute names that are still present (not replaced by OID)
fn randomize_remaining_attrs(filter: &str) -> String {
    let mut result = filter.to_string();

    // Collect all attribute names: both from OID_MAP and CASE_ONLY_ATTRS
    let mut all_attrs: Vec<&str> = OID_MAP.iter().map(|(name, _)| *name).collect();
    all_attrs.extend(CASE_ONLY_ATTRS.iter().copied());

    for name in all_attrs {
        let lower = result.to_lowercase();
        if !lower.contains(name) {
            continue;
        }
        let randomized = randomize_case(name);
        let lower_result = result.to_lowercase();
        if let Some(pos) = lower_result.find(name) {
            result = format!(
                "{}{}{}",
                &result[..pos],
                randomized,
                &result[pos + name.len()..]
            );
        }
    }

    result
}

// ══════════════════════════════════════════════════════════════
//  Technique 3: Hex Encoding (full + partial)
// ══════════════════════════════════════════════════════════════

fn hex_encode_value(s: &str) -> String {
    s.bytes().map(|b| format!("\\{:02x}", b)).collect()
}

/// Partial hex encoding: only encode a random subset of chars
fn partial_hex_encode(s: &str) -> String {
    let mut rng = rand::thread_rng();
    let bytes = s.as_bytes();
    let mut result = String::new();
    for &b in bytes {
        if b.is_ascii_alphanumeric() && rng.gen_bool(0.45) {
            result.push_str(&format!("\\{:02x}", b));
        } else {
            result.push(b as char);
        }
    }
    result
}

fn should_hex_encode(value: &str) -> bool {
    if value.is_empty()
        || value == "*"
        || value.starts_with("1.2.840")
        || value.starts_with("2.5.4")
        || value.starts_with("0.9.")
        || value.chars().all(|c| c.is_ascii_hexdigit() || c == '\\')
    {
        return false;
    }
    if value.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    true
}

fn hex_encode_values(filter: &str) -> String {
    let mut result = String::new();
    let chars: Vec<char> = filter.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        if chars[i] == '=' && i > 0 {
            // Extract the attribute name before '='
            let attr_start = result.rfind('(').map(|p| p + 1).unwrap_or(0);
            let bang_offset = if result[attr_start..].starts_with('!') { 1 } else { 0 };
            let attr_name = result[attr_start + bang_offset..].trim().to_string();

            result.push('=');
            i += 1;

            let mut value = String::new();
            while i < chars.len() && chars[i] != ')' {
                if chars[i] == '\\' && i + 2 < chars.len() {
                    value.push(chars[i]);
                    value.push(chars[i + 1]);
                    value.push(chars[i + 2]);
                    i += 3;
                } else {
                    value.push(chars[i]);
                    i += 1;
                }
            }

            // Skip hex encoding for objectClass/objectCategory values
            let attr_lower = attr_name.to_lowercase();
            let skip_hex = NO_HEX_VALUE_ATTRS.iter()
                .any(|&a| attr_lower == a || attr_lower.starts_with(a));

            if !skip_hex && should_hex_encode(&value) {
                let mut rng = rand::thread_rng();
                match rng.gen_range(0..=2) {
                    0 => result.push_str(&hex_encode_value(&value)),
                    1 => result.push_str(&partial_hex_encode(&value)),
                    _ => result.push_str(&value),
                }
            } else {
                result.push_str(&value);
            }
        } else {
            result.push(chars[i]);
            i += 1;
        }
    }

    result
}

// ══════════════════════════════════════════════════════════════
//  Technique 5: Nested Parentheses Wrapping
// ══════════════════════════════════════════════════════════════

fn add_nested_parens(filter: &str) -> String {
    let mut rng = rand::thread_rng();
    let depth = rng.gen_range(1..=2);
    let mut result = filter.to_string();
    for _ in 0..depth {
        result = format!("({})", result);
    }
    result
}

// ══════════════════════════════════════════════════════════════
//  Technique 7: Decoy Attribute Noise
// ══════════════════════════════════════════════════════════════

fn generate_decoy_clause() -> String {
    let mut rng = rand::thread_rng();
    let attr = DECOY_ATTRS[rng.gen_range(0..DECOY_ATTRS.len())];
    let randomized_attr = randomize_case(attr);

    match rng.gen_range(0..=1) {
        0 => format!("(!({}=*))", randomized_attr),
        _ => format!("(!({}={}))", randomize_case("description"), hex_encode_value(&random_string(5..10))),
    }
}

fn random_string(range: std::ops::Range<usize>) -> String {
    let mut rng = rand::thread_rng();
    let len = rng.gen_range(range);
    (0..len).map(|_| rng.gen_range(b'a'..=b'z') as char).collect()
}

// ══════════════════════════════════════════════════════════════
//  Technique 8: Double Negation (!(!attr=value))
// ══════════════════════════════════════════════════════════════

fn apply_double_negation(filter: &str) -> String {
    let mut rng = rand::thread_rng();
    let mut result = filter.to_string();

    if !rng.gen_bool(0.25) {
        return result;
    }

    let re = regex_for_simple_filter();
    if let Some(captures) = re.find(&result) {
        let matched = captures.as_str();
        if !matched.starts_with("(!") && !matched.starts_with("(&") && !matched.starts_with("(|") {
            let inner = &matched[1..matched.len()-1];
            let negated = format!("(!(!({})))", inner);
            result = result.replacen(matched, &negated, 1);
        }
    }

    result
}

use std::sync::LazyLock;
use regex::Regex;

fn regex_for_simple_filter() -> &'static Regex {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\([a-zA-Z0-9.]+=[^\)\(]+\)").unwrap()
    });
    &RE
}

// ══════════════════════════════════════════════════════════════
//  Noise Assembly
// ══════════════════════════════════════════════════════════════

fn add_noise(filter: &str) -> String {
    let mut rng = rand::thread_rng();
    let num_decoys = rng.gen_range(1..=3);
    let mut decoys: Vec<String> = (0..num_decoys).map(|_| generate_decoy_clause()).collect();

    if filter.starts_with("(&") {
        let inner = &filter[2..filter.len()-1];
        decoys.push(inner.to_string());
        // Shuffle
        for i in (1..decoys.len()).rev() {
            let j = rng.gen_range(0..=i);
            decoys.swap(i, j);
        }
        format!("(&{})", decoys.join(""))
    } else {
        format!("(&{}{})", decoys.join(""), filter)
    }
}

// ══════════════════════════════════════════════════════════════
//  Core Obfuscation Pipeline
// ══════════════════════════════════════════════════════════════

pub fn obfuscate_filter(filter: &str) -> String {
    let mut rng = rand::thread_rng();
    let mut result = filter.to_string();

    // Stage 1: Attribute-level — OID replacement or case randomization (not both)
    if rng.gen_bool(0.6) {
        result = replace_attributes_in_filter(&result);
    } else {
        result = randomize_remaining_attrs(&result);
    }

    // Stage 2: Value-level — hex encoding (conservative)
    result = hex_encode_values(&result);

    // Stage 3: Structure-level
    if rng.gen_bool(0.25) {
        result = apply_double_negation(&result);
    }

    // Stage 4: Noise injection (always)
    result = add_noise(&result);

    // Stage 5: Nested parens (20%)
    if rng.gen_bool(0.2) {
        result = add_nested_parens(&result);
    }

    result
}

// ══════════════════════════════════════════════════════════════
//  Pre-built Obfuscated Filters
// ══════════════════════════════════════════════════════════════

pub fn filter_all_samaccountname(obfuscate: bool) -> String {
    let raw = "(samaccountname=*)";
    if obfuscate { obfuscate_filter(raw) } else { raw.to_string() }
}

pub fn filter_users(obfuscate: bool) -> String {
    let raw = "(|(samaccounttype=805306368)(samaccounttype=805306370))";
    if obfuscate { obfuscate_filter(raw) } else { raw.to_string() }
}

pub fn filter_groups(obfuscate: bool) -> String {
    let raw = "(|(samaccounttype=268435456)(samaccounttype=268435457)(samaccounttype=536870912)(samaccounttype=536870913))";
    if obfuscate { obfuscate_filter(raw) } else { raw.to_string() }
}

#[allow(dead_code)]
pub fn filter_computers(obfuscate: bool) -> String {
    let raw = "(samaccounttype=805306369)";
    if obfuscate { obfuscate_filter(raw) } else { raw.to_string() }
}

#[allow(dead_code)]
pub fn filter_computers_no_msa(obfuscate: bool) -> String {
    let raw = "(&(samaccounttype=805306369)(!(objectclass=msDS-GroupManagedServiceAccount))(!(objectclass=msDS-ManagedServiceAccount)))";
    if obfuscate { obfuscate_filter(raw) } else { raw.to_string() }
}

pub fn filter_domains(obfuscate: bool) -> String {
    let raw = "(objectclass=domain)";
    if obfuscate { obfuscate_filter(raw) } else { raw.to_string() }
}

pub fn filter_gpos(obfuscate: bool) -> String {
    let raw = "(&(objectcategory=groupPolicyContainer)(flags=*))";
    if obfuscate { obfuscate_filter(raw) } else { raw.to_string() }
}

pub fn filter_ous(obfuscate: bool) -> String {
    let raw = "(objectcategory=organizationalUnit)";
    if obfuscate { obfuscate_filter(raw) } else { raw.to_string() }
}

pub fn filter_containers(obfuscate: bool) -> String {
    let raw = "(&(!(objectClass=groupPolicyContainer))(objectClass=container))";
    if obfuscate { obfuscate_filter(raw) } else { raw.to_string() }
}

#[allow(dead_code)]
pub fn filter_domain_controllers(obfuscate: bool) -> String {
    let raw = "(userAccountControl:1.2.840.113556.1.4.803:=8192)";
    if obfuscate { obfuscate_filter(raw) } else { raw.to_string() }
}

pub fn filter_trusted_domains(obfuscate: bool) -> String {
    let raw = "(objectclass=trusteddomain)";
    if obfuscate { obfuscate_filter(raw) } else { raw.to_string() }
}

#[allow(dead_code)]
pub fn filter_configuration(obfuscate: bool) -> String {
    let raw = "(objectClass=configuration)";
    if obfuscate { obfuscate_filter(raw) } else { raw.to_string() }
}

pub fn filter_cert_templates(obfuscate: bool) -> String {
    let raw = "(objectclass=pKICertificateTemplate)";
    if obfuscate { obfuscate_filter(raw) } else { raw.to_string() }
}

pub fn filter_root_ca(obfuscate: bool) -> String {
    let raw = "(&(objectclass=certificationAuthority)(cn=*))";
    if obfuscate { obfuscate_filter(raw) } else { raw.to_string() }
}

pub fn filter_enterprise_ca(obfuscate: bool) -> String {
    let raw = "(objectclass=pKIEnrollmentService)";
    if obfuscate { obfuscate_filter(raw) } else { raw.to_string() }
}

pub fn filter_nt_auth_store(obfuscate: bool) -> String {
    let raw = "(&(objectclass=certificationAuthority)(cn=NTAuthCertificates))";
    if obfuscate { obfuscate_filter(raw) } else { raw.to_string() }
}

pub fn filter_issuance_policy(obfuscate: bool) -> String {
    let raw = "(objectclass=msPKI-Enterprise-Oid)";
    if obfuscate { obfuscate_filter(raw) } else { raw.to_string() }
}

#[allow(dead_code)]
pub fn filter_schema_guids(obfuscate: bool) -> String {
    let raw = "(schemaidguid=*)";
    if obfuscate { obfuscate_filter(raw) } else { raw.to_string() }
}

#[allow(dead_code)]
pub fn filter_all_objects(obfuscate: bool) -> String {
    let raw = "(objectclass=*)";
    if obfuscate { obfuscate_filter(raw) } else { raw.to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_encode() {
        assert_eq!(hex_encode_value("user"), "\\75\\73\\65\\72");
    }

    #[test]
    fn test_oid_replacement() {
        assert_eq!(replace_with_oid("objectclass"), "2.5.4.0");
        assert_eq!(replace_with_oid("samaccounttype"), "1.2.840.113556.1.4.8");
    }

    #[test]
    fn test_case_randomization() {
        let result = randomize_case("objectclass");
        assert_eq!(result.to_lowercase(), "objectclass");
    }

    #[test]
    fn test_replace_attrs_preserves_extensible_match() {
        let input = "(userAccountControl:1.2.840.113556.1.4.803:=8192)";
        let result = replace_attributes_in_filter(input);
        // Must NOT destroy the matching rule OID
        assert!(result.contains("1.2.840.113556.1.4.803:="));
    }

    #[test]
    fn test_replace_attrs_simple_equality() {
        let input = "(samaccounttype=805306368)";
        let result = replace_attributes_in_filter(input);
        assert!(result.contains("1.2.840.113556.1.4.8="));
        assert!(!result.contains("samaccounttype"));
    }

    #[test]
    fn test_obfuscate_produces_different() {
        let raw = "(objectclass=domain)";
        let obfuscated = obfuscate_filter(raw);
        assert_ne!(raw, obfuscated);
    }

    #[test]
    fn test_filter_users_obfuscated() {
        let f = filter_users(true);
        assert_ne!(f, "(|(samaccounttype=805306368)(samaccounttype=805306370))");
    }

    #[test]
    fn test_each_filter_runs() {
        assert!(!filter_users(true).is_empty());
        assert!(!filter_groups(true).is_empty());
        assert!(!filter_computers(true).is_empty());
        assert!(!filter_domains(true).is_empty());
        assert!(!filter_gpos(true).is_empty());
        assert!(!filter_ous(true).is_empty());
        assert!(!filter_containers(true).is_empty());
        assert!(!filter_trusted_domains(true).is_empty());
    }

    #[test]
    fn test_all_filters_valid_structure() {
        // Every obfuscated filter must have balanced parentheses
        for _ in 0..10 {
            for f in [
                filter_users(true),
                filter_groups(true),
                filter_computers(true),
                filter_domains(true),
                filter_gpos(true),
                filter_ous(true),
                filter_containers(true),
            ] {
                let open = f.chars().filter(|&c| c == '(').count();
                let close = f.chars().filter(|&c| c == ')').count();
                assert_eq!(open, close, "Unbalanced parens in: {}", f);
            }
        }
    }

    #[test]
    fn test_print_obfuscated_filters() {
        println!("\n=== Sample obfuscated filters ===\n");
        for label_fn in [
            ("domains", filter_domains as fn(bool) -> String),
            ("users", filter_users as fn(bool) -> String),
            ("groups", filter_groups as fn(bool) -> String),
            ("computers", filter_computers as fn(bool) -> String),
            ("gpos", filter_gpos as fn(bool) -> String),
            ("ous", filter_ous as fn(bool) -> String),
            ("containers", filter_containers as fn(bool) -> String),
        ] {
            for i in 0..3 {
                println!("{} [{}]: {}", label_fn.0, i, label_fn.1(true));
            }
            println!();
        }
    }

    /// Validate LDAP filter structure: every ( must match a ), no empty () pairs,
    /// no stray characters between filter elements, proper nesting
    #[test]
    fn test_ldap_filter_syntax_validation() {
        fn validate_ldap_filter(f: &str) -> Result<(), String> {
            // Check balanced parens
            let mut depth = 0;
            for (i, c) in f.chars().enumerate() {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth < 0 {
                            return Err(format!("Unmatched ')' at pos {} in: {}", i, f));
                        }
                    }
                    _ => {}
                }
            }
            if depth != 0 {
                return Err(format!("Unmatched '(' in: {}", f));
            }
            // Check no empty () pairs
            if f.contains("()") {
                return Err(format!("Empty () pair in: {}", f));
            }
            // Check filter starts with (
            if !f.starts_with('(') || !f.ends_with(')') {
                return Err(format!("Filter must start/end with parens: {}", f));
            }
            Ok(())
        }

        for _ in 0..20 {
            for f in [
                filter_users(true),
                filter_groups(true),
                filter_computers(true),
                filter_domains(true),
                filter_gpos(true),
                filter_ous(true),
                filter_containers(true),
            ] {
                validate_ldap_filter(&f).unwrap();
            }
        }
    }

    #[test]
    fn test_objectclass_values_never_hex_encoded() {
        for _ in 0..50 {
            let f = filter_domains(true);
            assert!(!f.contains(r"\64\6f\6d\61\69\6e"),
                "objectClass value 'domain' was hex-encoded: {}", f);
            assert!(f.to_lowercase().contains("domain"),
                "objectClass value must be plaintext: {}", f);
        }
        for _ in 0..50 {
            let f = filter_containers(true);
            assert!(f.to_lowercase().contains("container"),
                "objectClass value 'container' must be plaintext: {}", f);
            assert!(f.to_lowercase().contains("grouppolicycontainer"),
                "objectClass value 'groupPolicyContainer' must be plaintext: {}", f);
        }
    }

    #[test]
    fn test_objectcategory_never_oid_replaced() {
        for _ in 0..50 {
            let f = filter_gpos(true);
            let lower = f.to_lowercase();
            assert!(lower.contains("objectcategory"),
                "objectCategory must not be OID-replaced: {}", f);
            assert!(lower.contains("grouppolicycontainer"),
                "objectCategory value must be plaintext: {}", f);
        }
    }

    #[test]
    fn test_oid_replaced_attrs_preserve_values() {
        for _ in 0..50 {
            let f = filter_groups(true);
            assert!(f.contains("268435456") || f.contains("268435457") || f.contains("536870912"),
                "samaccounttype values must remain numeric: {}", f);
        }
    }
}