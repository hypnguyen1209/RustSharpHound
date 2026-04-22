# RustSharpHound

A Rust port of [SharpHound](https://github.com/SpecterOps/BloodHound) — the BloodHound Active Directory data collector, with built-in LDAP query obfuscation and **31 prebuilt attack path queries**.

## Features

- **Windows SSPI Auto-Authentication** — Automatically uses the current user's domain credentials via Windows SSPI (GSSAPI). No username or password needed on domain-joined machines.
- **LDAP Query Obfuscation** — Applies [MaLDAPtive](https://github.com/synacktiv/MaLDAPtive)-style obfuscation to LDAP filters:
  - OID attribute replacement
  - Case randomization
  - Value hex encoding (full and partial)
  - Decoy attribute noise injection
  - Nested parentheses wrapping
  - Double negation
- **31 Prebuilt Queries** — Run BloodHound-style queries directly against collected data, offline or live. Includes attack path analysis via BFS graph traversal.
- **Full ACL Collection** — Retrieves `nTSecurityDescriptor` via LDAP SD_FLAGS control with proper paging, parsing DACLs into BloodHound-compatible ACEs.
- **ADCS Support** — Collects Root CAs, Enterprise CAs, NTAuthStores, Certificate Templates, Issuance Policies, and AIA CAs.
- **Schema GUID Cache** — Dynamically builds a GUID cache from the Schema NC for accurate ACE right name resolution.
- **Two-Pass Collection** — Pass 1 collects raw objects, Pass 2 resolves cross-references (group members, ACE principals, ContainedBy, ChildObjects, GPO links, High Value targets).
- **Automatic Large Environment Handling** — Splits queries alphabetically when AD returns `sizeLimitExceeded`, with automatic two-character prefix fallback.
- **Auto Domain Detection** — Resolves domain and domain controller from `USERDNSDOMAIN`/`USERDOMAIN` environment variables.
- **Single Static Binary** — Compiles to a small, self-contained Windows executable with no runtime dependencies.

## Usage

### Basic (domain-joined machine, auto-auth)

```bash
rust-sharphound.exe
```

### With explicit credentials

```bash
rust-sharphound.exe --ldapusername user --ldappassword pass -d lab.local
```

### Specific collection methods

```bash
rust-sharphound.exe -c Group,ACL,ObjectProps
```

### Disable obfuscation

```bash
rust-sharphound.exe --no-obfuscation
```

### Dump all sAMAccountName values

```bash
rust-sharphound.exe --dumpnames
```

### Show generated LDAP filters

```bash
rust-sharphound.exe --ldapquery
```

### Output options

```bash
rust-sharphound.exe -o /tmp/output --zippassword secret --prettyprint
```

## Prebuilt Queries

Queries can run against live-collected data or offline from a BloodHound ZIP/JSON directory.

### List available queries

```bash
rust-sharphound.exe --query list
```

### Run a query against live collection

```bash
rust-sharphound.exe -c DCOnly --query domain-admins
```

### Run a query against offline data

```bash
rust-sharphound.exe --query kerberoastable --query-dir ./output/
rust-sharphound.exe --query kerberoastable --query-dir ./BloodHound_20260421.zip
```

### Run all queries after collection

```bash
rust-sharphound.exe -c DCOnly --query-all
```

### Available Queries

| ID | Category | Description |
|----|----------|-------------|
| `domain-admins` | Domain Info | List all members of Domain Admins (recursive) |
| `domain-trusts` | Domain Info | Map all domain trust relationships |
| `high-value` | Domain Info | Find all high value targets |
| `unsupported-os` | Domain Info | Computers running unsupported OS |
| `disabled-accounts` | Domain Info | Disabled users and computers |
| `admin-count` | Dangerous Privileges | AdminSDHolder protected objects (adminCount=1) |
| `kerberoastable` | Kerberos | Users with SPNs (Kerberoastable) |
| `kerberoastable-users` | Kerberos | Detailed Kerberoastable user listing |
| `asrep-roastable` | Kerberos | Users with DONT_REQ_PREAUTH |
| `dcsync` | Dangerous Privileges | Principals with DCSync rights |
| `unconstrained-delegation` | Dangerous Privileges | Objects with unconstrained delegation |
| `computers-ucd` | Dangerous Privileges | Computers with unconstrained delegation |
| `delegated` | Dangerous Privileges | Constrained delegation configurations |
| `generic-all` | Dangerous Privileges | All GenericAll (full control) ACEs |
| `password-not-required` | Dangerous Privileges | Accounts with PASSWORD_NOT_REQUIRED |
| `password-never-expires` | Dangerous Privileges | Users with DONT_EXPIRE_PASSWORD |
| `laps` | Domain Info | LAPS status on computers |
| `domain-admin-logons` | Sessions | DA logons to non-DC computers |
| `local-admins` | Sessions | Local admin access data |
| `sessions` | Sessions | Active session data |
| `foreign-group-members` | Domain Info | Cross-domain group membership |
| `cert-templates` | ADCS | Vulnerable certificate templates |
| `owned-edges` | Attack Paths | Edges from owned/DA users to computers |
| `large-groups-outbound` | Attack Paths | Large built-in groups with outbound control |
| `excessive-control` | Attack Paths | Non-Tier Zero objects with excessive control |
| `control-adminsdholder` | Attack Paths | Non-Tier Zero principals controlling AdminSDHolder objects |
| `paths-to-high-value` | Attack Paths | Shortest paths from Domain Users to High Value targets |
| `paths-da-from-computers` | Attack Paths | Shortest paths from computers to Domain Admins |
| `paths-da-from-nonprivileged` | Attack Paths | Shortest paths from non-privileged groups to DA |
| `groups-reset-password` | Attack Paths | Groups that can reset passwords |
| `groups-local-admin` | Attack Paths | Groups with local admin rights |
| `users-local-admin` | Attack Paths | Users with local admin rights |

## CLI Options

| Flag | Description |
|------|-------------|
| `-c, --collectionmethods` | Collection methods (Default, Group, ACL, ObjectProps, Trusts, Container, DCOnly, All, ...) |
| `-d, --domain` | Domain to enumerate |
| `-o, --outputdirectory` | Output directory (default: `.`) |
| `--ldapusername` | LDAP username |
| `--ldappassword` | LDAP password |
| `--domaincontroller` | Override domain controller |
| `--secureldap` | Use LDAPS (port 636) |
| `--no-obfuscation` | Disable LDAP filter obfuscation |
| `--dumpnames` | Dump all sAMAccountName values and exit |
| `--ldapquery` | Print LDAP filters to console |
| `--query <id>` | Run a prebuilt query (`list` to see all) |
| `--query-dir <path>` | Directory or ZIP with BloodHound JSON for offline queries |
| `--query-all` | Run all prebuilt queries after collection |
| `--nozip` | Don't zip output files |
| `--zippassword` | Password-protect the zip |
| `--prettyprint` | Pretty-print JSON output |
| `-v, --verbose` | Enable verbose/debug logging |
| `--distinguishedname` | Base DN for LDAP search |
| `--stealth` | Stealth collection mode |
| `-l, --Loop` | Loop computer collection |

## Building

Requires [Rust](https://rustup.rs/) with the MSVC toolchain.

```bash
cargo build --release
```

The binary will be at `target/release/rust-sharphound.exe`.

## How It Works

1. **Connect** — Resolves the domain controller via DNS and connects over LDAP/LDAPS.
2. **Authenticate** — Uses Windows SSPI (GSSAPI) for transparent domain authentication, or falls back to simple bind with explicit credentials.
3. **Schema Cache** — Queries the Schema NC to build a GUID-to-name cache for ACE right resolution.
4. **Obfuscate** — Each LDAP search filter is randomly obfuscated through a multi-stage pipeline. Failed filters are retried with fresh randomization, falling back to raw after 3 attempts.
5. **Collect** — Two-pass architecture:
   - **Pass 1**: Collects users, groups, computers, domains, GPOs, OUs, containers, and ADCS objects with paged LDAP searches. Security descriptors are retrieved via SD_FLAGS control with 500-entry paging.
   - **Pass 2**: Resolves cross-references — group member SIDs, ACE principal types, ContainedBy, ChildObjects, GPO links, SPN targets, SID history, and high-value target classification.
6. **Computer Enumeration** — Optionally enumerates sessions, local groups, and open ports on computers (after LDAP disconnect to avoid timeouts).
7. **Query** — Runs prebuilt queries against collected data using BFS graph traversal for attack path analysis.
8. **Output** — Writes BloodHound-compatible JSON and packages into a zip archive.

## Obfuscation Techniques

The obfuscation pipeline applies these techniques in random combination:

| Technique | Description |
|-----------|-------------|
| OID Replacement | Replaces attribute names (e.g., `objectclass`) with their schema OIDs (e.g., `2.5.4.0`) |
| Case Randomization | Randomly uppercases/lowercases attribute name characters |
| Hex Encoding | Encodes filter values as `\XX` hex sequences (full or partial) |
| Decoy Attributes | Injects `(!(fakeAttr=*))` clauses that always evaluate true |
| Double Negation | Wraps clauses as `(!(!attr=value))` |
| Nested Parens | Adds extra parenthesization layers |

## License

This project is for authorized security testing and educational purposes only.
