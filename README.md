# RustSharpHound

A Rust port of [SharpHound](https://github.com/SpecterOps/BloodHound) - the BloodHound Active Directory data collector, with built-in LDAP query obfuscation to evade detection.

## Features

- **Windows SSPI Auto-Authentication** - Automatically uses the current user's domain credentials via Windows SSPI (GSSAPI). No username or password needed on domain-joined machines.
- **LDAP Query Obfuscation** - Applies [MaLDAPtive](https://github.com/synacktiv/MaLDAPtive)-style obfuscation techniques to LDAP filters:
  - OID attribute replacement
  - Case randomization
  - Value hex encoding (full and partial)
  - Decoy attribute noise injection
  - Nested parentheses wrapping
  - Double negation
- **Automatic Large Environment Handling** - Splits queries alphabetically when AD returns `sizeLimitExceeded`, with automatic two-character prefix fallback.
- **Auto Domain Detection** - Resolves domain and domain controller from `USERDNSDOMAIN`/`USERDOMAIN` environment variables.
- **Collection Methods** - Group, ACL, ObjectProps, Trusts, Container, Session, LocalAdmin, GPOLocalGroup, and more.
- **Output Formats** - BloodHound-compatible JSON files, optionally zipped with password protection.
- **Single Static Binary** - Compiles to a small, self-contained Windows executable with no runtime dependencies.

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

1. **Connect** - Resolves the domain controller via DNS and connects over LDAP/LDAPS.
2. **Authenticate** - Uses Windows SSPI (GSSAPI) for transparent domain authentication, or falls back to simple bind with explicit credentials.
3. **Obfuscate** - Each LDAP search filter is randomly obfuscated through a multi-stage pipeline (OID replacement, case randomization, hex encoding, noise injection). If a filter causes a parse error or returns no results, it's retried with fresh randomization, falling back to the raw filter after 3 attempts.
4. **Collect** - Queries users, groups, computers, domains, GPOs, OUs, and containers using paged searches. For large environments exceeding AD's size limit, queries are split alphabetically by `sAMAccountName` prefix.
5. **Output** - Writes BloodHound-compatible JSON and packages into a zip archive.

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
