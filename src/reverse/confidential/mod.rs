//! Confidentiality scanning and deterministic pseudonymization/redaction for `.frasm` sources.
//!
//! This module implements a lexer-driven, five-category confidentiality pipeline for
//! [`frameassembly reverse -c` / `--confidential`](crate::reverse) and library callers:
//!
//! 1. **IP addresses & subnets (`ip_count` / `obfuscate_ips`)**: Prefix-preserving Crypto-PAn
//!    anonymization using `aes::Aes128` for IPv4 (32-bit) and IPv6 (128-bit), preserving
//!    unspecified, loopback, broadcast, and multicast ranges while clamping unicast outputs out of
//!    reserved blocks and skipping `dhcp subnetmask` and SNMP OID literals.
//! 2. **MAC addresses & L2 discovery (`mac_and_l2_count` / `obfuscate_macs_and_l2`)**: HMAC-SHA256
//!    pseudonymization of unicast MAC addresses (setting locally administered bit, clearing
//!    multicast bit) and Layer 2 discovery strings (LLDP, CDP, UDLD, VTP, DTP, EAPOL, IS-IS,
//!    PPPoE, CFM, GOOSE, R-GOOSE, and SV), preserving multicast/broadcast/zero MACs, even-length
//!    hex formatting, and TLV length bounds.
//! 3. **L7 hostnames, domains, URIs & subscriber IDs (`names_and_ids_count` / `obfuscate_names_and_ids`)**:
//!    Hierarchical domain-label pseudonymization (`lbl-<6hex>...example`, keeping labels `<= 63` B
//!    and domains `<= 253` B and preserving MX preference prefixes), structure-preserving URI/URL
//!    redaction, ISO 3779-safe 17-char `doip vin`, and 15-digit `gtpc imsi` pseudonymization.
//! 4. **L7 credentials & auth headers (`credentials_count` / `redact_credentials`)**: Redacts
//!    communities, usernames, passwords (`"REDACTED1234"` for SNMPv3 `auth`/`priv` while preserving
//!    `<alg>`), sensitive HTTP/SIP `header "<name>" "<val>"` entries, mail addresses
//!    (`"redacted@example.com"`), LDAP DNs/filters, and hex-validated cryptographic fields
//!    (`engineid`, `guidprefix`, `tcpao`, `mptcp`, `tfo`, `tcpmd5`, `ckn`, `nonce`, DTLS `cookie`).
//! 5. **Free-text bodies, comments & raw payloads (`payloads_and_bodies_count` / `cut_payloads_and_bodies`)**:
//!    Removes entire modifier clauses (`comment`, `payload`, `hexpayload`, `body`, `msg`,
//!    `message`, telnet `data`, `sql`, CQL `query`, `errmsg`, and SNMP `varbind <oid> string "..."`)
//!    with clean horizontal whitespace collapsing.

mod crypto;
mod edits;
mod rules;

use alloc::string::String;
use alloc::vec::Vec;
use std::collections::HashMap;
use std::path::PathBuf;

use crate::error::CompilerError;

use self::crypto::CryptoEngine;
use self::edits::{
    BlockKind, apply_text_edits, collect_confidential_edits, collect_confidential_edits_in_block,
};

/// Key-management mode for `frameassembly reverse -c` (`--confidential`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfidentialKeyMode {
    /// Generate a fresh ephemeral 32-byte key from the OS CSPRNG without saving it to disk.
    Ephemeral,
    /// Generate a fresh 32-byte key and write it as `64` lowercase hex + `\n` after prompts finish.
    SaveKey(PathBuf),
    /// Load an existing 32-byte key from a `64`-hex keyfile for cross-capture pseudonymization.
    LoadKey(PathBuf),
}

/// Reusable per-line confidential scanner and redactor for `O(1)` RAM streaming `reverse -c`.
pub(crate) struct LineRedactor {
    /// Cryptographic engine holding domain-separated AES-128, pad, and HMAC-SHA256 subkeys.
    engine: CryptoEngine,
    /// Selected confidentiality category toggles.
    options: ConfidentialOptions,
    /// Mapping from original unicast IPv6 bottom 24 bits to anonymized bottom 24 bits for SNMC redaction.
    snmc_map: HashMap<[u8; 3], [u8; 3]>,
}

impl LineRedactor {
    /// Creates a new streaming line redactor initialized from `options` and Pass 1's `snmc_low24` set.
    pub(crate) fn new(options: ConfidentialOptions, host_ipv6s: &[core::net::Ipv6Addr]) -> Self {
        let engine = CryptoEngine::new(options.key);
        let mut snmc_map = HashMap::new();
        for &ipv6 in host_ipv6s {
            if !self::crypto::is_preserved_ipv6(ipv6) {
                let orig = ipv6.octets();
                let anon = engine.anonymize_ipv6(ipv6).octets();
                snmc_map.insert(
                    [orig[13], orig[14], orig[15]],
                    [anon[13], anon[14], anon[15]],
                );
            }
        }
        Self {
            engine,
            options,
            snmc_map,
        }
    }

    /// Scans a single `host ... { ... }` line and updates `inventory` and `snmc_low24` keys.
    pub(crate) fn scan_host_line(
        line: &str,
        inventory: &mut ConfidentialInventory,
        snmc_low24: &mut HashMap<[u8; 3], [u8; 3]>,
    ) -> Result<(), CompilerError> {
        let options = ConfidentialOptions::all_enabled([0u8; 32]);
        let mut unused_edits = Vec::new();
        collect_confidential_edits_in_block(
            line,
            BlockKind::Host,
            &options,
            None,
            snmc_low24,
            inventory,
            &mut unused_edits,
            false,
        )
    }

    /// Scans a single packet statement line inside `compile { ... }` and updates `inventory` and `snmc_low24`.
    pub(crate) fn scan_statement_line(
        line: &str,
        inventory: &mut ConfidentialInventory,
        snmc_low24: &mut HashMap<[u8; 3], [u8; 3]>,
    ) -> Result<(), CompilerError> {
        let options = ConfidentialOptions::all_enabled([0u8; 32]);
        let mut unused_edits = Vec::new();
        collect_confidential_edits_in_block(
            line,
            BlockKind::Statements,
            &options,
            None,
            snmc_low24,
            inventory,
            &mut unused_edits,
            false,
        )
    }

    /// Redacts a single `host ... { ... }` line in place using the configured key and category toggles.
    pub(crate) fn redact_host_line(&mut self, line: &str) -> Result<String, CompilerError> {
        let mut unused_inventory = ConfidentialInventory::default();
        let mut edits = Vec::new();
        collect_confidential_edits_in_block(
            line,
            BlockKind::Host,
            &self.options,
            Some(&self.engine),
            &mut self.snmc_map,
            &mut unused_inventory,
            &mut edits,
            true,
        )?;
        Ok(apply_text_edits(line, &mut edits))
    }

    /// Redacts a single statement line inside `compile { ... }` using the configured key and category toggles.
    pub(crate) fn redact_statement_line(&mut self, line: &str) -> Result<String, CompilerError> {
        let mut unused_inventory = ConfidentialInventory::default();
        let mut edits = Vec::new();
        collect_confidential_edits_in_block(
            line,
            BlockKind::Statements,
            &self.options,
            Some(&self.engine),
            &mut self.snmc_map,
            &mut unused_inventory,
            &mut edits,
            true,
        )?;
        Ok(apply_text_edits(line, &mut edits))
    }
}

/// Counts of detected confidential items grouped into the five interactive redaction categories.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConfidentialInventory {
    /// Count of IPv4/IPv6 addresses, CIDRs, and IP-valued string fields (Category 1).
    pub ip_count: usize,
    /// Count of unicast MAC addresses and Layer 2 discovery identifiers (Category 2).
    pub mac_and_l2_count: usize,
    /// Count of L7 hostnames, domains, URIs, and subscriber/node identifiers (Category 3).
    pub names_and_ids_count: usize,
    /// Count of credentials, communities, auth headers, and secret tokens/keys (Category 4).
    pub credentials_count: usize,
    /// Count of comments, raw payloads, bodies, messages, and SQL/CQL clauses (Category 5).
    pub payloads_and_bodies_count: usize,
}

impl ConfidentialInventory {
    /// Returns `true` if any confidential item was detected across the five categories.
    #[must_use]
    pub const fn has_any(&self) -> bool {
        self.ip_count > 0
            || self.mac_and_l2_count > 0
            || self.names_and_ids_count > 0
            || self.credentials_count > 0
            || self.payloads_and_bodies_count > 0
    }

    /// Increments the counter associated with `category`.
    pub(super) fn record(&mut self, category: ConfidentialCategory) {
        match category {
            ConfidentialCategory::Ip => self.ip_count += 1,
            ConfidentialCategory::MacAndL2 => self.mac_and_l2_count += 1,
            ConfidentialCategory::NamesAndIds => self.names_and_ids_count += 1,
            ConfidentialCategory::Credentials => self.credentials_count += 1,
            ConfidentialCategory::PayloadsAndBodies => self.payloads_and_bodies_count += 1,
        }
    }
}

/// Configuration specifying the per-run secret key and which confidentiality categories to transform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfidentialOptions {
    /// 256-bit secret key (`[0..16]` for AES-128, `[16..32]` for Crypto-PAn pad seed, full 32 B for HMAC).
    pub key: [u8; 32],
    /// Whether to anonymize IPv4/IPv6 addresses, CIDRs, and IP-valued string fields (Category 1).
    pub obfuscate_ips: bool,
    /// Whether to pseudonymize unicast MAC addresses and L2 discovery strings (Category 2).
    pub obfuscate_macs_and_l2: bool,
    /// Whether to pseudonymize L7 hostnames, domains, URIs, and subscriber/node IDs (Category 3).
    pub obfuscate_names_and_ids: bool,
    /// Whether to redact credentials, auth headers, cookies, tokens, and hex keys (Category 4).
    pub redact_credentials: bool,
    /// Whether to remove comments, payloads, hexpayloads, bodies, messages, and SQL/CQL clauses (Category 5).
    pub cut_payloads_and_bodies: bool,
}

impl ConfidentialOptions {
    /// Returns an options preset enabling every category (used during inventory scanning).
    const fn all_enabled(key: [u8; 32]) -> Self {
        Self {
            key,
            obfuscate_ips: true,
            obfuscate_macs_and_l2: true,
            obfuscate_names_and_ids: true,
            redact_credentials: true,
            cut_payloads_and_bodies: true,
        }
    }

    /// Returns `true` if `category` is enabled in this configuration.
    pub(super) const fn is_enabled(&self, category: ConfidentialCategory) -> bool {
        match category {
            ConfidentialCategory::Ip => self.obfuscate_ips,
            ConfidentialCategory::MacAndL2 => self.obfuscate_macs_and_l2,
            ConfidentialCategory::NamesAndIds => self.obfuscate_names_and_ids,
            ConfidentialCategory::Credentials => self.redact_credentials,
            ConfidentialCategory::PayloadsAndBodies => self.cut_payloads_and_bodies,
        }
    }
}

/// Internal classification tag for each confidentiality finding and text edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ConfidentialCategory {
    /// Category 1: IP addresses, CIDRs, and IP-valued string modifiers.
    Ip,
    /// Category 2: Unicast MAC addresses and L2 discovery identifiers.
    MacAndL2,
    /// Category 3: L7 hostnames, domains, URIs, and subscriber/node identifiers.
    NamesAndIds,
    /// Category 4: Credentials, auth headers, cookies, tokens, and hex keys.
    Credentials,
    /// Category 5: Free-text bodies, comments, queries, and raw payloads.
    PayloadsAndBodies,
}

/// Non-overlapping byte-span replacement to apply to the original `.frasm` source string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TextEdit {
    /// Inclusive starting byte offset in the original source text.
    pub(super) start: usize,
    /// Exclusive ending byte offset in the original source text.
    pub(super) end: usize,
    /// Replacement text inserted in place of `source[start..end]`.
    pub(super) replacement: String,
}

/// Scans `frasm_source` and counts confidential items across all five categories without modifying it.
///
/// # Errors
/// Returns [`CompilerError::LexError`] if `frasm_source` cannot be tokenized.
pub fn scan_confidential_inventory(
    frasm_source: &str,
) -> Result<ConfidentialInventory, CompilerError> {
    let options = ConfidentialOptions::all_enabled([0u8; 32]);
    let (inventory, _) = collect_confidential_edits(frasm_source, &options, false)?;
    Ok(inventory)
}

/// Applies the selected confidentiality transformations to `frasm_source` and re-parses the result.
///
/// # Errors
/// Returns a [`CompilerError`] if `frasm_source` fails to lex or if the sanitized output fails to parse.
pub fn apply_confidential_redaction(
    frasm_source: &str,
    options: &ConfidentialOptions,
) -> Result<String, CompilerError> {
    let (_, mut edits) = collect_confidential_edits(frasm_source, options, true)?;
    let sanitized = apply_text_edits(frasm_source, &mut edits);
    let _ = crate::parser::parse_program(&sanitized)?;
    Ok(sanitized)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test assertions"
)]
mod tests {
    use super::crypto::{CryptoEngine, is_preserved_ipv4, is_preserved_ipv6, try_anonymize_cidr};
    use super::*;
    use crate::backend::compile_program;
    use crate::parser::{parse_program, validate_semantics};
    use core::net::{Ipv4Addr, Ipv6Addr};

    /// Deterministic test key used across all confidentiality unit tests.
    const TEST_KEY: [u8; 32] = [
        0x10, 0x22, 0x34, 0x46, 0x58, 0x6a, 0x7c, 0x8e, 0x91, 0xa3, 0xb5, 0xc7, 0xd9, 0xeb, 0xfd,
        0x0f, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
        0xcd, 0xef,
    ];

    /// Helper returning options with all five confidentiality categories enabled.
    fn all_options(key: [u8; 32]) -> ConfidentialOptions {
        ConfidentialOptions::all_enabled(key)
    }

    /// Parses, semantically validates, and compiles `source` to guarantee sanitized output stays valid.
    fn assert_valid_and_compilable(source: &str) {
        let program =
            parse_program(source).unwrap_or_else(|error| panic!("parse failed: {error}\n{source}"));
        validate_semantics(&program, source)
            .unwrap_or_else(|error| panic!("validate failed: {error}\n{source}"));
        compile_program(&program)
            .unwrap_or_else(|error| panic!("compile failed: {error}\n{source}"));
    }

    /// Verifies IPv4 `/24` and IPv6 `/64` prefix preservation, reserved-range preservation, and unicast clamping.
    #[test]
    fn test_cryptopan_prefix_preservation_and_reserved_ranges() {
        let engine = CryptoEngine::new(TEST_KEY);

        let v4_a = engine.anonymize_ipv4(Ipv4Addr::new(10, 42, 7, 10));
        let v4_b = engine.anonymize_ipv4(Ipv4Addr::new(10, 42, 7, 200));
        let v4_c = engine.anonymize_ipv4(Ipv4Addr::new(10, 42, 8, 10));
        assert_eq!(&v4_a.octets()[..3], &v4_b.octets()[..3]);
        assert_ne!(v4_a.octets()[3], v4_b.octets()[3]);
        assert_ne!(&v4_a.octets()[..3], &v4_c.octets()[..3]);
        assert_ne!(v4_a, Ipv4Addr::new(10, 42, 7, 10));

        // Reserved IPv4 addresses (exact partition `0/8 ∪ 127/8 ∪ 224/3`) remain unchanged.
        for preserved in [
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(0, 1, 2, 3),
            Ipv4Addr::new(255, 255, 255, 255),
            Ipv4Addr::new(240, 1, 2, 3),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(224, 0, 0, 251),
            Ipv4Addr::new(239, 255, 255, 250),
        ] {
            assert_eq!(engine.anonymize_ipv4(preserved), preserved);
        }

        // Cycle-walking never outputs reserved space and is injective across non-preserved inputs.
        let mut seen_v4 = std::collections::HashSet::new();
        for first_octet in 1u8..=223 {
            if first_octet == 127 {
                continue;
            }
            let input = Ipv4Addr::new(first_octet, 10, 20, 30);
            let mapped = engine.anonymize_ipv4(input);
            assert!(!is_preserved_ipv4(mapped), "mapped into P_v4: {mapped}");
            assert!(seen_v4.insert(mapped), "collision on {input} -> {mapped}");
        }

        // IPv4-mapped IPv6 delegates its low 32 bits directly to `anonymize_ipv4`.
        let mapped_in: Ipv6Addr = "::ffff:10.42.7.10".parse().unwrap();
        let mapped_out = engine.anonymize_ipv6(mapped_in);
        assert_eq!(mapped_out, v4_a.to_ipv6_mapped());
        assert_eq!(
            engine.anonymize_ipv6("::ffff:127.0.0.1".parse().unwrap()),
            "::ffff:127.0.0.1".parse::<Ipv6Addr>().unwrap()
        );

        let v6_a = engine.anonymize_ipv6("2001:db8:abcd:1234::1".parse().unwrap());
        let v6_b = engine.anonymize_ipv6("2001:db8:abcd:1234::cafe".parse().unwrap());
        assert_eq!(&v6_a.octets()[..8], &v6_b.octets()[..8]);
        assert_ne!(&v6_a.octets()[8..], &v6_b.octets()[8..]);
        assert!(!is_preserved_ipv6(v6_a));

        // Reserved IPv6 addresses remain unchanged.
        for preserved in [
            Ipv6Addr::UNSPECIFIED,
            Ipv6Addr::LOCALHOST,
            "ff02::1".parse::<Ipv6Addr>().unwrap(),
        ] {
            assert_eq!(engine.anonymize_ipv6(preserved), preserved);
        }

        // Supernet CIDRs `/1..=/7` v4 and `/1..=/15` v6 stay canonical and outside reserved partitions.
        let v4_super = try_anonymize_cidr("16.0.0.0/4", Some(&engine))
            .unwrap()
            .unwrap();
        let v4_super_ip: Ipv4Addr = v4_super.split('/').next().unwrap().parse().unwrap();
        assert!(!is_preserved_ipv4(v4_super_ip));
        assert_eq!(v4_super_ip.octets()[0] & 0x0f, 0);

        let v6_super = try_anonymize_cidr("2000::/3", Some(&engine))
            .unwrap()
            .unwrap();
        let v6_super_ip: Ipv6Addr = v6_super.split('/').next().unwrap().parse().unwrap();
        assert!(!is_preserved_ipv6(v6_super_ip));

        // Hex case and integer base normalization produce identical HMAC outputs.
        assert_eq!(
            engine.pseudonymize_l2_value("DEADBEEF", 16),
            engine.pseudonymize_l2_value("deadbeef", 16)
        );
        assert_eq!(
            engine.anonymize_u16(b"frasm-cred-u16-v1", "0x1234"),
            engine.anonymize_u16(b"frasm-cred-u16-v1", "4660")
        );
        assert_eq!(
            engine.anonymize_u32(b"frasm-cred-u32-v1", "0x100"),
            engine.anonymize_u32(b"frasm-cred-u32-v1", "256")
        );

        // Solicited-Node Multicast rewrites bottom 24 bits to match anonymized IPv6 target.
        let snmc_src = "host h1 { ip 2001:db8::1 mac 02:00:00:00:00:01 }\n\
                        host h2 { ip 2001:db8::abcd mac 02:00:00:00:00:02 }\n\
                        compile {\n\
                            h1 -> h2 ndp neighborsolicit target 2001:db8::abcd dstmac 33:33:ff:00:ab:cd\n\
                        }\n";
        let snmc_opts = ConfidentialOptions {
            key: TEST_KEY,
            obfuscate_ips: true,
            obfuscate_macs_and_l2: false,
            obfuscate_names_and_ids: false,
            redact_credentials: false,
            cut_payloads_and_bodies: false,
        };
        let snmc_redacted = apply_confidential_redaction(snmc_src, &snmc_opts).unwrap();
        let anon_h2 = engine
            .anonymize_ipv6("2001:db8::abcd".parse().unwrap())
            .octets();
        let expected_snmc_mac = format!(
            "33:33:ff:{:02x}:{:02x}:{:02x}",
            anon_h2[13], anon_h2[14], anon_h2[15]
        );
        assert!(
            snmc_redacted.contains(&expected_snmc_mac),
            "{snmc_redacted}"
        );
    }

    /// Verifies `dhcp subnetmask` is skipped, CIDRs stay network-aligned, and AMS NetIDs redact their IPv4 prefix.
    #[test]
    fn test_ip_redaction_skips_subnetmask_and_handles_cidr_and_ams() {
        let source = r#"
host host1 { ip 10.20.30.10 mac 00:11:22:33:44:55 }
host host2 { ip 10.20.30.20 mac 00:11:22:33:44:66 }
compile {
    host1 -> host2 dhcp offer yiaddr 10.20.30.50 subnetmask 255.255.255.0 router 10.20.30.1
    host1 -> host2 bgp update prefix "10.20.30.0/24" nexthop 10.20.30.254
    host1 -> host2 dns response qname "host.corp.local" qtype "a" rdata "10.20.30.99"
    host1 -> host2 ams read targetnetid "192.168.1.10.1.1" srcnetid "192.168.1.20.1.1"
    host1 -> host2 http get hosthdr "[2001:db8::1]:8443" uri "/api/v1/items?secret=abc"
}
"#;
        let options = ConfidentialOptions {
            key: TEST_KEY,
            obfuscate_ips: true,
            obfuscate_macs_and_l2: false,
            obfuscate_names_and_ids: false,
            redact_credentials: false,
            cut_payloads_and_bodies: false,
        };
        let sanitized = apply_confidential_redaction(source, &options).expect("redact IPs");
        assert!(sanitized.contains("subnetmask 255.255.255.0"));
        assert!(!sanitized.contains("10.20.30.10"));
        assert!(!sanitized.contains("10.20.30.50"));
        assert!(!sanitized.contains("10.20.30.0/24"));
        assert!(sanitized.contains(".0/24"));
        assert!(!sanitized.contains("10.20.30.99"));
        assert!(!sanitized.contains("192.168.1.10.1.1"));
        assert!(sanitized.contains(".1.1\""));
        assert!(!sanitized.contains("[2001:db8::1]:8443"));
        assert!(sanitized.contains(":8443\""));
        assert!(sanitized.contains("/api/v1/items?secret=abc"));
        assert_valid_and_compilable(&sanitized);
    }

    /// Verifies MAC OUI scrubbing preserves multicast/broadcast/zero MACs and L2 discovery hex/length invariants.
    #[test]
    fn test_mac_and_l2_discovery_redaction() {
        let source = r#"
host host1 { mac 00:50:56:aa:bb:cc }
host host2 { mac 01:80:c2:00:00:0e }
compile {
    host1 -> host2 lldp chassisid "core-sw-01" portid "Gi1/0/1" sysname "dc1-leaf-01" sysdesc "IOS XE prod" dstmac 01:80:c2:00:00:0e
    host1 -> host2 cdp deviceid "sw-secret" portid "Eth0/0" swversion "17.9" platform "C9300"
    host1 -> host2 pppoe padi servicename "corp-fiber" acname "bng-01" hostuniq "deadbeef" accookie "01020304"
    host1 -> host2 goose gocbref "SUB1/LLN0$GO$gcb" datset "SUB1/LLN0$ds" goid "breaker-1"
    host1 -> host2 eapol identity "alice@corp.local"
}
"#;
        let options = ConfidentialOptions {
            key: TEST_KEY,
            obfuscate_ips: false,
            obfuscate_macs_and_l2: true,
            obfuscate_names_and_ids: false,
            redact_credentials: false,
            cut_payloads_and_bodies: false,
        };
        let sanitized = apply_confidential_redaction(source, &options).expect("redact L2");
        assert!(!sanitized.contains("00:50:56:aa:bb:cc"));
        assert!(sanitized.contains("01:80:c2:00:00:0e"));
        assert!(!sanitized.contains("core-sw-01"));
        assert!(!sanitized.contains("dc1-leaf-01"));
        assert!(!sanitized.contains("sw-secret"));
        assert!(!sanitized.contains("corp-fiber"));
        assert!(!sanitized.contains("deadbeef"));
        assert!(!sanitized.contains("alice@corp.local"));
        assert_valid_and_compilable(&sanitized);
    }

    /// Verifies DNS/MX label bounds, URI path/query redaction, VIN/IMSI formatting, and subscriber IDs.
    #[test]
    fn test_names_domains_uris_vin_and_imsi_redaction() {
        let source = r#"
host host1 { ip 10.1.0.1 mac 02:00:00:00:00:01 }
host host2 { ip 10.1.0.2 mac 02:00:00:00:00:02 }
compile {
    host1 -> host2 dns response qname "api.internal.corp.local" qtype "mx" rdata "10 mail.internal.corp.local"
    host1 -> host2 tls clienthello sni "vault.corp.local"
    host1 -> host2 http get uri "/users/alice/profile?token=supersecret&page=2" hosthdr "portal.corp.local"
    host1 -> host2 sip invite uri "sip:alice@pbx.corp.local:5060" from "<sip:alice@pbx.corp.local>" callid "call-999@pbx.corp.local"
    host1 -> host2 doip vehiclevin vin "1HGCM82633A004352"
    host1 -> host2 gtpc createsessionrequest imsi "310410123456789" apn "corp.iot.mnc010"
}
"#;
        let options = ConfidentialOptions {
            key: TEST_KEY,
            obfuscate_ips: false,
            obfuscate_macs_and_l2: false,
            obfuscate_names_and_ids: true,
            redact_credentials: false,
            cut_payloads_and_bodies: false,
        };
        let sanitized = apply_confidential_redaction(source, &options).expect("redact names");
        assert!(!sanitized.contains("internal.corp.local"));
        assert!(!sanitized.contains("pbx.corp.local"));
        assert!(sanitized.contains("rdata \"10 lbl-"));
        assert!(sanitized.contains(".example\""));
        assert!(!sanitized.contains("vault.corp.local"));
        assert!(!sanitized.contains("supersecret"));
        assert!(sanitized.contains("token=REDACTED&page=REDACTED"));
        assert!(sanitized.contains("uri \"/seg-"));
        assert!(!sanitized.contains("1HGCM82633A004352"));
        assert!(!sanitized.contains("310410123456789"));

        let vin_start = sanitized.find("vin \"").expect("vin present") + 5;
        let vin_end = sanitized[vin_start..].find('"').expect("vin quote") + vin_start;
        let redacted_vin = &sanitized[vin_start..vin_end];
        assert_eq!(redacted_vin.len(), 17);
        assert!(
            redacted_vin
                .bytes()
                .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit())
        );

        let imsi_start = sanitized.find("imsi \"").expect("imsi present") + 6;
        let imsi_end = sanitized[imsi_start..].find('"').expect("imsi quote") + imsi_start;
        let redacted_imsi = &sanitized[imsi_start..imsi_end];
        assert_eq!(redacted_imsi.len(), 15);
        assert!(redacted_imsi.bytes().all(|ch| ch.is_ascii_digit()));
        assert_valid_and_compilable(&sanitized);
    }

    /// Verifies SNMPv3 `engineid`/`auth`/`priv`, HTTP auth headers, SMTP/LDAP, TCP/MKA/RTPS hex, and Category 5 cuts.
    #[test]
    fn test_credentials_and_payload_stripping_all_categories() {
        let source = r#"
host host1 { ip 10.90.0.1 mac 00:1a:2b:3c:4d:5e }
host host2 { ip 10.90.0.2 mac 00:1a:2b:3c:4d:5f }
compile {
    host1 -> host2 snmp2 get community "corp-secret" oid 1.3.6.1 varbind 1.3.6.1 string "router-secret-note"
    host1 -> host2 snmp3 get user "netadmin" engineid "80001f8880abcdef12" contextname "prod" auth sha256 "MyAuthPass99!" priv aes "MyPrivPass99!"
    host1 -> host2 http post uri "/login" header "Authorization" "Bearer secret-jwt" header "Content-Type" "application/json" header "Cookie" "sid=xyz" body "password=hunter2" comment "captured on core-01"
    host1 -> host2 smtp mailfrom "alice@corp.local" rcptto "bob@corp.local" body "confidential memo"
    host1 -> host2 ldap searchreq basedn "dc=corp,dc=local" filter "(uid=alice)"
    host1 -> host2 tcp syn tcpao "0102030405060708" mptcp "aabbccddeeff0011" tfo "1122334455667788" payload "cleartext"
    host1 -> host2 rtps data guidprefix "0102030405060708090a0b0c"
    host1 -> host2 mka ckn "00112233445566778899aabbccddeeff"
    host1 -> host2 ikev2 auth msgid 1
    host1 -> host2 udp dstport 5000 hexpayload "deadbeef" wait 5ms
    host1 -> host2 syslog msg "secret audit event"
}
"#;
        let inventory = scan_confidential_inventory(source).expect("scan inventory");
        assert!(inventory.has_any());
        assert!(inventory.ip_count >= 2);
        assert!(inventory.mac_and_l2_count >= 2);
        assert!(inventory.names_and_ids_count >= 1);
        assert!(inventory.credentials_count >= 12);
        assert!(inventory.payloads_and_bodies_count >= 7);

        let sanitized =
            apply_confidential_redaction(source, &all_options(TEST_KEY)).expect("redact all");
        assert!(!sanitized.contains("corp-secret"));
        assert!(!sanitized.contains("router-secret-note"));
        assert!(!sanitized.contains("varbind"));
        assert!(!sanitized.contains("netadmin"));
        assert!(!sanitized.contains("80001f8880abcdef12"));
        assert!(sanitized.contains("auth sha256 \"REDACTED1234\""));
        assert!(sanitized.contains("priv aes \"REDACTED1234\""));
        assert!(!sanitized.contains("Bearer secret-jwt"));
        assert!(sanitized.contains("header \"Authorization\" \"REDACTED\""));
        assert!(sanitized.contains("header \"Content-Type\" \"application/json\""));
        assert!(sanitized.contains("header \"Cookie\" \"REDACTED\""));
        assert!(!sanitized.contains("password=hunter2"));
        assert!(!sanitized.contains("comment "));
        assert!(!sanitized.contains("payload "));
        assert!(!sanitized.contains("hexpayload "));
        assert!(!sanitized.contains("secret audit event"));
        assert!(sanitized.contains("mailfrom \"redacted@example.com\""));
        assert!(sanitized.contains("rcptto \"redacted@example.com\""));
        assert!(sanitized.contains("basedn \"dc=redacted\""));
        assert!(sanitized.contains("filter \"(objectClass=*)\""));
        assert!(sanitized.contains("ikev2 auth msgid 1"));
        assert!(!sanitized.contains("0102030405060708090a0b0c"));
        assert!(!sanitized.contains("00112233445566778899aabbccddeeff"));
        assert_valid_and_compilable(&sanitized);
    }

    /// Verifies numeric keys (`rrcp`/`rldp authkey`, `ts2 privkey`, `foe password`) and audit misses redact cleanly.
    #[test]
    fn test_confidential_redaction_numeric_keys_and_audit_fixes() {
        let source = r#"
host host1 { ip 10.77.0.1 mac 00:11:22:33:44:55 }
host host2 { ip 10.77.0.2 mac 00:11:22:33:44:66 }
compile {
    host1 -> host2 rrcp authkey 0x1234
    host1 -> host2 rldp authkey 0xabcd
    host1 -> host2 ts2 privkey 987654321
    host1 -> host2 foe password 135792468
    host1 -> host2 hpfeeds secret "deadbeef01020304"
    host1 -> host2 kafka key "user-secret-key"
    host1 -> host2 lwres queryname "secret.internal.corp"
    host1 -> host2 chap message "auth failed for alice"
}
"#;
        let inv = scan_confidential_inventory(source).expect("scan inventory");
        assert!(
            inv.credentials_count >= 6,
            "expected at least 6 credential hits"
        );
        assert!(
            inv.names_and_ids_count >= 1,
            "expected at least 1 name/id hit"
        );
        assert!(
            inv.payloads_and_bodies_count >= 1,
            "expected at least 1 payload/body hit"
        );

        let redacted = apply_confidential_redaction(source, &all_options(TEST_KEY))
            .expect("redact numeric keys");
        for (idx, needle) in [
            "0x1234",
            "0xabcd",
            "987654321",
            "135792468",
            "deadbeef01020304",
            "user-secret-key",
            "secret.internal.corp",
            "auth failed for alice",
        ]
        .iter()
        .enumerate()
        {
            assert!(
                !redacted.contains(needle),
                "unexpected value leaked at check #{idx}"
            );
        }
        assert_valid_and_compilable(&redacted);
    }
}
