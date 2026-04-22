use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use ldap3::controls::RawControl;
use ldap3::adapters::PagedResults;
use std::time::Duration;
use thiserror::Error;

use crate::cli::Args;

#[derive(Debug, Error)]
pub enum LdapError {
    #[error("LDAP connection error: {0}")]
    Connection(String),
    #[error("LDAP bind error: {0}")]
    Bind(String),
    #[error("LDAP search error: {0}")]
    Search(String),
    #[error("LDAP parse error: {0}")]
    Parse(String),
    #[error("No results found")]
    #[allow(dead_code)]
    NoResults,
}

pub struct LdapClient {
    ldap: Ldap,
    search_base: String,
    domain: String,
    domain_sid: String,
    pub obfuscate: bool,
    pub show_query: bool,
}

impl LdapClient {
    /// Connect and authenticate to LDAP server
    pub async fn connect(args: &Args) -> Result<Self, LdapError> {
        let settings = LdapConnSettings::new()
            .set_conn_timeout(Duration::from_secs(10));

        let url = args.ldap_url();
        log::info!("Connecting to LDAP server: {}", url);

        let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &url)
            .await
            .map_err(|e| LdapError::Connection(e.to_string()))?;

        ldap3::drive!(conn);

        // Resolve the actual DC hostname via rootDSE (works without auth)
        let dc_hostname = Self::resolve_dc_hostname(&mut ldap).await
            .unwrap_or_else(|| args.ldap_server());
        log::info!("DC hostname resolved: {}", dc_hostname);

        // Authenticate
        if let (Some(username), Some(password)) = (&args.ldap_username, &args.ldap_password) {
            log::info!("Authenticating with username/password");
            ldap.simple_bind(username, password)
                .await
                .map_err(|e| LdapError::Bind(e.to_string()))?;
        } else if !dc_hostname.is_empty() {
            log::info!("Attempting Windows SSPI (GSSAPI) bind to {}", dc_hostname);
            ldap.sasl_gssapi_bind(&dc_hostname).await
                .map_err(|e| LdapError::Bind(format!(
                    "SSPI bind failed ({}). Hint: provide --ldapusername and --ldappassword",
                    e
                )))?;
            log::info!("Authenticated via Windows SSPI");
        } else {
            ldap.simple_bind("", "")
                .await
                .map_err(|e| LdapError::Bind(e.to_string()))?;
        }

        let domain = args.domain.clone()
            .or_else(|| Args::detected_domain())
            .unwrap_or_else(|| "unknown".to_string());

        let search_base = args.distinguished_name.clone().unwrap_or_else(|| {
            domain_to_dn(&domain)
        });

        let domain_sid = Self::fetch_domain_sid(&mut ldap, &search_base).await
            .unwrap_or_default();

        log::info!("Domain: {}, Search Base: {}", domain, search_base);
        log::info!("Domain SID: {}", domain_sid);

        Ok(Self {
            ldap,
            search_base,
            domain,
            domain_sid,
            obfuscate: !args.no_obfuscation,
            show_query: args.show_ldap_query,
        })
    }

    /// Query rootDSE for dnsHostName to resolve the actual DC FQDN
    async fn resolve_dc_hostname(ldap: &mut Ldap) -> Option<String> {
        let (rs, _res) = ldap
            .search("", Scope::Base, "(objectclass=*)", &["dnsHostName"])
            .await
            .ok()?
            .success()
            .ok()?;

        let entry = rs.first()?;
        let se = SearchEntry::construct(entry.clone());
        se.attrs.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("dnshostname"))
            .and_then(|(_, v)| v.first().cloned())
    }

    async fn fetch_domain_sid(ldap: &mut Ldap, search_base: &str) -> Result<String, LdapError> {
        let (rs, _res) = ldap
            .search(search_base, Scope::Base, "(objectclass=*)", &["objectSid"])
            .await
            .map_err(|e| LdapError::Search(e.to_string()))?
            .success()
            .map_err(|e| LdapError::Search(e.to_string()))?;

        if let Some(entry) = rs.first() {
            let se = SearchEntry::construct(entry.clone());
            // objectSid is binary — check bin_attrs first
            if let Some(sid) = se.bin_attrs.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("objectsid"))
                .and_then(|(_, v)| v.first())
                .map(|bytes| parse_sid(bytes))
            {
                if !sid.is_empty() {
                    return Ok(sid);
                }
            }
            // Fallback: check string attrs
            if let Some(sid) = se.attrs.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("objectsid"))
                .and_then(|(_, v)| v.first())
                .map(|s| parse_sid(s.as_bytes()))
            {
                if !sid.is_empty() {
                    return Ok(sid);
                }
            }
            log::warn!("objectSid not found in domain root entry");
        }
        Err(LdapError::Parse("Could not fetch domain SID".to_string()))
    }

    /// Re-authenticate on the same connection to reset protocol state
    pub async fn rebind(&mut self, args: &Args) -> Result<(), LdapError> {
        if let (Some(username), Some(password)) = (&args.ldap_username, &args.ldap_password) {
            self.ldap.simple_bind(username, password).await
                .map_err(|e| LdapError::Bind(e.to_string()))?;
        } else {
            let dc_hostname = Self::resolve_dc_hostname(&mut self.ldap).await
                .unwrap_or_else(|| args.ldap_server());
            self.ldap.sasl_gssapi_bind(&dc_hostname).await
                .map_err(|e| LdapError::Bind(format!("SSPI rebind failed: {}", e)))?;
        }
        Ok(())
    }

    /// Create a fresh LDAP connection (for ACL queries that need SD_FLAGS)
    pub async fn reconnect(args: &Args) -> Result<Self, LdapError> {
        Self::connect(args).await
    }

    pub async fn paged_search(
        &mut self,
        raw_filter: &str,
        attrs: &[&str],
    ) -> Result<Vec<SearchEntry>, LdapError> {
        // Obfuscate if enabled, with retry on parse errors
        for attempt in 0..4 {
            let filter = if self.obfuscate && attempt < 3 {
                crate::ldap::obfuscator::obfuscate_filter(raw_filter)
            } else if self.obfuscate {
                // Final fallback: use raw filter
                log::warn!("Obfuscation retries exhausted, using raw filter");
                raw_filter.to_string()
            } else {
                raw_filter.to_string()
            };

            if self.show_query {
                println!("[LDAP] Filter: {}", filter);
            }

            match self.ldap_search(&filter, attrs).await {
                Ok(entries) => {
                    // If obfuscated filter returned 0 results, retry — the filter may be
                    // syntactically valid but not match anything due to broken OID replacement
                    if entries.is_empty() && self.obfuscate && attempt < 3 {
                        log::warn!("Obfuscated filter returned 0 results (attempt {}), retrying", attempt + 1);
                        continue;
                    }
                    return Ok(entries);
                }
                Err(LdapError::Search(ref msg)) if msg.contains("sizeLimitExceeded") || msg.contains("rc=4") => {
                    log::info!("Size limit exceeded, splitting query alphabetically");
                    return self.alphabetical_search(&filter, attrs).await;
                }
                Err(LdapError::Search(ref msg)) if msg.contains("parse error") && self.obfuscate && attempt < 3 => {
                    log::warn!("Filter parse error (attempt {}), retrying with new obfuscation", attempt + 1);
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        Err(LdapError::Search("All filter attempts failed".to_string()))
    }

    async fn ldap_search(
        &mut self,
        filter: &str,
        attrs: &[&str],
    ) -> Result<Vec<SearchEntry>, LdapError> {
        let needs_sd = attrs.iter().any(|a| a.eq_ignore_ascii_case("nTSecurityDescriptor"));

        if needs_sd {
            // nTSecurityDescriptor requires SD_FLAGS control and proper LDAP paging.
            // ldap3's search() does NOT page — it sends a single non-paged request,
            // which crashes the BER decoder when thousands of SD blobs come back at once.
            // streaming_search_with(PagedResults) pages in chunks of 500 and preserves
            // the SD_FLAGS control on every page request.
            let sd_flags = RawControl {
                ctype: "1.2.840.113556.1.4.801".to_string(),
                crit: false,
                val: Some(ber_wrap_sd_flags(7)),
            };
            self.ldap.with_controls(vec![sd_flags]);

            let mut stream = self.ldap
                .streaming_search_with(
                    PagedResults::new(500),
                    &self.search_base,
                    Scope::Subtree,
                    filter,
                    attrs.to_vec(),
                )
                .await
                .map_err(|e| LdapError::Search(e.to_string()))?;

            let mut entries = Vec::new();
            loop {
                match stream.next().await {
                    Ok(Some(re)) => {
                        // Skip referrals (tag 19) and intermediate messages (tag 25)
                        if re.is_ref() || re.is_intermediate() {
                            continue;
                        }
                        entries.push(SearchEntry::construct(re));
                    }
                    Ok(None) => break,
                    Err(e) => {
                        log::warn!("SD_FLAGS stream error after {} entries: {}", entries.len(), e);
                        break;
                    }
                }
            }
            let _ = stream.finish().await;
            log::info!("Paged SD_FLAGS search returned {} entries", entries.len());
            Ok(entries)
        } else {
            let (rs, _res) = self.ldap
                .search(&self.search_base, Scope::Subtree, filter, attrs)
                .await
                .map_err(|e| LdapError::Search(e.to_string()))?
                .success()
                .map_err(|e| LdapError::Search(e.to_string()))?;

            let entries: Vec<SearchEntry> = rs.into_iter().map(SearchEntry::construct).collect();
            log::info!("Search returned {} entries", entries.len());
            Ok(entries)
        }
    }

    /// Split a search into A-Z prefix queries to avoid sizeLimitExceeded
    async fn alphabetical_search(
        &mut self,
        filter: &str,
        attrs: &[&str],
    ) -> Result<Vec<SearchEntry>, LdapError> {
        let mut all_entries = Vec::new();

        // First try the original filter as-is (might work for some)
        // Then split by sAMAccountName prefix
        let prefixes: Vec<char> = "abcdefghijklmnopqrstuvwxyz0123456789".chars().collect();

        for prefix in &prefixes {
            let split_filter = if filter.starts_with("(&") {
                let inner = &filter[2..filter.len()-1];
                format!("(&{}(samaccountname={}*))", inner, prefix)
            } else {
                format!("(&{}(samaccountname={}*))", filter, prefix)
            };

            if self.show_query {
                println!("[LDAP] Split: {}", split_filter);
            }

            match self.ldap_search(&split_filter, attrs).await {
                Ok(entries) => all_entries.extend(entries),
                Err(e) => {
                    log::warn!("Split search '{}' failed: {}", prefix, e);
                    // Try even finer: split by two-char prefix
                    for c2 in "abcdefghijklmnopqrstuvwxyz".chars() {
                        let fine_filter = if filter.starts_with("(&") {
                            let inner = &filter[2..filter.len()-1];
                            format!("(&{}(samaccountname={}{}*))", inner, prefix, c2)
                        } else {
                            format!("(&{}(samaccountname={}{}*))", filter, prefix, c2)
                        };
                        match self.ldap_search(&fine_filter, attrs).await {
                            Ok(entries) => all_entries.extend(entries),
                            Err(_) => continue,
                        }
                    }
                }
            }
        }

        log::info!("Alphabetical search returned {} total entries", all_entries.len());
        Ok(all_entries)
    }

    #[allow(dead_code)]
    pub async fn search_under(
        &mut self,
        base_dn: &str,
        filter: &str,
        attrs: &[&str],
        scope: Scope,
    ) -> Result<Vec<SearchEntry>, LdapError> {
        let (rs, _res) = self
            .ldap
            .search(base_dn, scope, filter, attrs)
            .await
            .map_err(|e| LdapError::Search(e.to_string()))?
            .success()
            .map_err(|e| LdapError::Search(e.to_string()))?;

        Ok(rs.into_iter().map(SearchEntry::construct).collect())
    }

    #[allow(dead_code)]
    pub fn search_base(&self) -> &str { &self.search_base }
    pub fn domain(&self) -> &str { &self.domain }
    pub fn domain_sid(&self) -> &str { &self.domain_sid }

    pub async fn disconnect(mut self) -> Result<(), LdapError> {
        self.ldap.unbind()
            .await
            .map_err(|e| LdapError::Connection(e.to_string()))
    }
}

pub fn parse_sid(bytes: &[u8]) -> String {
    if bytes.len() < 8 {
        return String::new();
    }

    let revision = bytes[0];
    let sub_authority_count = bytes[1] as usize;
    let authority = u64::from_be_bytes([
        0, 0, bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);

    let mut sid = format!("S-{}-{}", revision, authority);

    for i in 0..sub_authority_count {
        let offset = 8 + i * 4;
        if offset + 4 <= bytes.len() {
            let sub_auth = u32::from_le_bytes([
                bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3],
            ]);
            sid.push_str(&format!("-{}", sub_auth));
        }
    }

    sid
}

pub fn parse_guid(bytes: &[u8]) -> String {
    if bytes.len() < 16 {
        return String::new();
    }
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        u16::from_le_bytes([bytes[4], bytes[5]]),
        u16::from_le_bytes([bytes[6], bytes[7]]),
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

pub fn parse_timestamp(s: &str) -> Option<i64> {
    let clean = s.trim_end_matches('Z')
        .split('.')
        .next()?
        .replace("+", "");

    chrono::NaiveDateTime::parse_from_str(&clean, "%Y%m%d%H%M%S")
        .ok()
        .map(|dt| dt.and_utc().timestamp())
}

/// BER-encode an SD_FLAGS integer value for LDAP control 1.2.840.113556.1.4.801
/// Value format: SEQUENCE { INTEGER flags }
/// For flags=7 (Owner+Group+DACL+SACL): 30 03 02 01 07
fn ber_wrap_sd_flags(flags: i32) -> Vec<u8> {
    // Handle multi-byte integers
    if flags < 0 {
        // Negative: use longer encoding
        vec![0x30, 0x07, 0x02, 0x05, 0x00, 0x00, 0x00, 0x00, flags as u8]
    } else if flags <= 127 {
        vec![0x30, 0x03, 0x02, 0x01, flags as u8]
    } else {
        // Multi-byte positive
        vec![0x30, 0x05, 0x02, 0x03, 0x00, (flags >> 8) as u8, flags as u8]
    }
}

/// Lookup attribute value, checking both string attrs and binary attrs.
/// For binary attrs, the raw bytes are wrapped in a String so callers can use .as_bytes().
pub fn get_attr(se: &SearchEntry, name: &str) -> Option<String> {
    let lower = name.to_lowercase();
    // Check string attrs first
    if let Some((_, v)) = se.attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(&lower)) {
        return v.first().cloned();
    }
    // Check binary attrs (objectSid, objectGUID, nTSecurityDescriptor, etc.)
    se.bin_attrs.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(&lower))
        .and_then(|(_, v)| v.first())
        .map(|bytes| unsafe { String::from_utf8_unchecked(bytes.clone()) })
}

/// Lookup all values for an attribute, checking both string and binary attrs.
pub fn get_attr_multi(se: &SearchEntry, name: &str) -> Vec<String> {
    let lower = name.to_lowercase();
    // Check string attrs first
    if let Some((_, v)) = se.attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(&lower)) {
        return v.clone();
    }
    // Check binary attrs
    se.bin_attrs.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(&lower))
        .map(|(_, v)| v.iter().map(|bytes| unsafe { String::from_utf8_unchecked(bytes.clone()) }).collect())
        .unwrap_or_default()
}

pub fn get_attr_int(se: &SearchEntry, name: &str) -> Option<i64> {
    get_attr(se, name).and_then(|v| v.parse().ok())
}

pub fn get_attr_bool(se: &SearchEntry, name: &str) -> Option<bool> {
    get_attr_int(se, name).map(|v| v != 0)
}

pub fn filetime_to_unix(ft: i64) -> Option<i64> {
    if ft == 0 || ft == i64::MAX { return None; }
    let unix_time = (ft / 10_000_000) - 11644473600;
    if unix_time > 0 { Some(unix_time) } else { None }
}

#[allow(dead_code)]
pub fn resolve_type_from_sam_account_type(sat: i64) -> &'static str {
    match sat {
        805306368 | 805306370 => "User",
        268435456 | 268435457 | 536870912 | 536870913 => "Group",
        805306369 => "Computer",
        _ => "Unknown",
    }
}

pub fn domain_to_dn(domain: &str) -> String {
    domain.split('.')
        .map(|part| format!("DC={}", part))
        .collect::<Vec<_>>()
        .join(",")
}
