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

use aes::Aes128;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit as _};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::ast::Protocol;
use crate::ast::registry::protocol_by_keyword;
use crate::error::CompilerError;
use crate::lexer::{SpannedSliceToken, Token, lex_with_slices};

use super::{bytes_to_hex_lower, escape_frasm_string, format_mac_lower};

/// HMAC-SHA256 type alias backed by the workspace's existing `hmac` and `sha2` crates.
type HmacSha256 = Hmac<Sha256>;

/// RFC 1035 maximum total wire length for a domain name without trailing dot.
const MAX_DNS_DOMAIN_BYTES: usize = 253;

/// Maximum length for non-LLDP Layer 2 discovery strings.
const MAX_L2_DISCOVERY_BYTES: usize = 253;

/// ISO 3779-safe uppercase alphanumeric alphabet (excludes `I`, `O`, and `Q`) for redacted VINs.
const VIN_ALPHABET: &[u8] = b"0123456789ABCDEFGHJKLMNPRSTUVWXYZ";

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
    fn record(&mut self, category: ConfidentialCategory) {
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
    const fn is_enabled(&self, category: ConfidentialCategory) -> bool {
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
enum ConfidentialCategory {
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
struct TextEdit {
    /// Inclusive starting byte offset in the original source text.
    start: usize,
    /// Exclusive ending byte offset in the original source text.
    end: usize,
    /// Replacement text inserted in place of `source[start..end]`.
    replacement: String,
}

/// Cryptographic state encapsulating the Crypto-PAn AES-128 cipher, pad block, and HMAC-SHA256 key.
struct CryptoEngine {
    /// AES-128 block cipher initialized with `key[0..16]`.
    aes_cipher: Aes128,
    /// Secret 128-bit padding block produced by encrypting `key[16..32]` with `aes_cipher`.
    pad_block: [u8; 16],
    /// Full 256-bit secret key used for domain-separated HMAC-SHA256 pseudonyms.
    hmac_key: [u8; 32],
}

impl CryptoEngine {
    /// Initializes a Crypto-PAn AES-128 engine and HMAC-SHA256 key from a 32-byte secret key.
    fn new(key: [u8; 32]) -> Self {
        let mut cipher_key_bytes = [0u8; 16];
        cipher_key_bytes.copy_from_slice(&key[0..16]);
        let aes_cipher = Aes128::new(&Array::from(cipher_key_bytes));

        let mut pad_seed_bytes = [0u8; 16];
        pad_seed_bytes.copy_from_slice(&key[16..32]);
        let mut pad_array = Array::from(pad_seed_bytes);
        aes_cipher.encrypt_block(&mut pad_array);

        let mut pad_block = [0u8; 16];
        pad_block.copy_from_slice(pad_array.as_slice());

        Self {
            aes_cipher,
            pad_block,
            hmac_key: key,
        }
    }

    /// Computes a domain-separated 32-byte HMAC-SHA256 digest over `value`.
    fn hmac_bytes(&self, domain: &[u8], value: &[u8]) -> [u8; 32] {
        let mut mac = match HmacSha256::new_from_slice(&self.hmac_key) {
            Ok(instance) => instance,
            Err(_) => return [0u8; 32],
        };
        mac.update(domain);
        mac.update(&[0u8]);
        mac.update(value);
        let tag = mac.finalize().into_bytes();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(tag.as_slice());
        digest
    }

    /// Produces `byte_len` deterministic lowercase hexadecimal bytes (`2 * byte_len` hex digits).
    fn hmac_hex(&self, domain: &[u8], value: &[u8], byte_len: usize) -> String {
        let mut output_bytes = Vec::with_capacity(byte_len);
        let mut counter: u32 = 0;
        while output_bytes.len() < byte_len {
            let mut mac = match HmacSha256::new_from_slice(&self.hmac_key) {
                Ok(instance) => instance,
                Err(_) => break,
            };
            mac.update(domain);
            mac.update(&counter.to_be_bytes());
            mac.update(value);
            let digest = mac.finalize().into_bytes();
            let remaining = byte_len - output_bytes.len();
            let take = remaining.min(digest.len());
            output_bytes.extend_from_slice(&digest.as_slice()[..take]);
            counter = counter.wrapping_add(1);
        }
        bytes_to_hex_lower(&output_bytes)
    }

    /// Computes the bit-by-bit Crypto-PAn XOR mask for an IPv4 or IPv6 address byte slice.
    fn cryptopan_transform(&self, input_bytes: &[u8], output_bytes: &mut [u8]) {
        let bit_count = input_bytes.len() * 8;
        let mut working_input = self.pad_block;
        output_bytes.fill(0);

        for bit_index in 0..bit_count {
            let byte_index = bit_index / 8;
            let bit_shift = 7 - (bit_index % 8);
            let input_bit = (input_bytes[byte_index] >> bit_shift) & 1;

            let mut block = Array::from(working_input);
            self.aes_cipher.encrypt_block(&mut block);
            let pad_bit = (block.as_slice()[0] >> 7) & 1;
            let anonymized_bit = input_bit ^ pad_bit;
            output_bytes[byte_index] |= anonymized_bit << bit_shift;

            let clear_mask = !(1u8 << bit_shift);
            working_input[byte_index] =
                (working_input[byte_index] & clear_mask) | (input_bit << bit_shift);
        }
    }

    /// Anonymizes an IPv4 address using prefix-preserving Crypto-PAn, preserving reserved ranges
    /// and clamping unicast outputs out of `0.0.0.0/8`, `127.0.0.0/8`, and `224.0.0.0/3`.
    fn anonymize_ipv4(&self, address: Ipv4Addr) -> Ipv4Addr {
        if is_preserved_ipv4(address) {
            return address;
        }
        let input_octets = address.octets();
        let mut output_octets = [0u8; 4];
        self.cryptopan_transform(&input_octets, &mut output_octets);
        clamp_ipv4_unicast(&mut output_octets);
        Ipv4Addr::from(output_octets)
    }

    /// Anonymizes an IPv6 address using prefix-preserving Crypto-PAn, preserving reserved ranges
    /// and clamping unicast outputs out of `::/16` and `ff00::/8`.
    fn anonymize_ipv6(&self, address: Ipv6Addr) -> Ipv6Addr {
        if is_preserved_ipv6(address) {
            return address;
        }
        let input_octets = address.octets();
        let mut output_octets = [0u8; 16];
        self.cryptopan_transform(&input_octets, &mut output_octets);
        clamp_ipv6_unicast(&mut output_octets);
        Ipv6Addr::from(output_octets)
    }

    /// Anonymizes an IPv4 or IPv6 address via Crypto-PAn while preserving reserved special ranges.
    fn anonymize_ip(&self, address: IpAddr) -> IpAddr {
        match address {
            IpAddr::V4(ipv4) => IpAddr::V4(self.anonymize_ipv4(ipv4)),
            IpAddr::V6(ipv6) => IpAddr::V6(self.anonymize_ipv6(ipv6)),
        }
    }

    /// Maps a unicast MAC address to a locally administered unicast MAC via HMAC-SHA256.
    fn anonymize_unicast_mac(&self, mac: [u8; 6]) -> [u8; 6] {
        if is_preserved_mac(mac) {
            return mac;
        }
        let digest = self.hmac_bytes(b"frasm-mac-v1", &mac);
        [
            (digest[0] & 0xfe) | 0x02,
            digest[1],
            digest[2],
            digest[3],
            digest[4],
            digest[5],
        ]
    }

    /// Pseudonymizes each DNS label hierarchically as `lbl-<6hex>...example` within RFC 1035 bounds.
    fn pseudonymize_domain(&self, domain: &str) -> String {
        let trimmed_trailing = domain.trim_end_matches('.');
        if trimmed_trailing.is_empty() {
            return domain.to_string();
        }
        let has_trailing_dot = domain.ends_with('.');
        let raw_labels: Vec<&str> = trimmed_trailing
            .split('.')
            .filter(|label| !label.is_empty())
            .collect();
        if raw_labels.is_empty() {
            return domain.to_string();
        }

        let mut pseudonym_labels: Vec<String> = Vec::with_capacity(raw_labels.len().max(2));
        if raw_labels.len() == 1 {
            let lowered = raw_labels[0].to_ascii_lowercase();
            let digest = self.hmac_bytes(b"frasm-label-v1", lowered.as_bytes());
            pseudonym_labels.push(format!("lbl-{}", bytes_to_hex_lower(&digest[..3])));
            pseudonym_labels.push(String::from("example"));
        } else {
            for label in &raw_labels[..raw_labels.len() - 1] {
                let lowered = label.to_ascii_lowercase();
                let digest = self.hmac_bytes(b"frasm-label-v1", lowered.as_bytes());
                pseudonym_labels.push(format!("lbl-{}", bytes_to_hex_lower(&digest[..3])));
            }
            pseudonym_labels.push(String::from("example"));
        }

        // Enforce RFC 1035 maximum domain length (`<= 253` bytes without trailing dot).
        let mut start_index = 0usize;
        let mut joined = pseudonym_labels.join(".");
        while joined.len() > MAX_DNS_DOMAIN_BYTES && start_index + 2 < pseudonym_labels.len() {
            start_index += 1;
            joined = pseudonym_labels[start_index..].join(".");
        }
        if has_trailing_dot {
            joined.push('.');
        }
        joined
    }

    /// Pseudonymizes an L2 discovery identifier, preserving MAC formatting, even-length hex, and length caps.
    fn pseudonymize_l2_value(&self, value: &str, max_bytes: usize) -> String {
        if let Some(mac) = parse_mac_bytes(value) {
            return format_mac_lower(self.anonymize_unicast_mac(mac));
        }
        if is_even_hex(value) {
            let byte_len = (value.len() / 2).min(max_bytes / 2).max(1);
            return self.hmac_hex(b"frasm-l2-hex-v1", value.as_bytes(), byte_len);
        }
        let digest = self.hmac_bytes(b"frasm-l2-v1", value.as_bytes());
        let candidate = format!("l2-{}", bytes_to_hex_lower(&digest[..5]));
        if candidate.len() <= max_bytes {
            candidate
        } else {
            candidate[..max_bytes].to_string()
        }
    }

    /// Produces a deterministic 17-character uppercase alphanumeric Vehicle Identification Number.
    fn pseudonymize_vin(&self, vin: &str) -> String {
        let digest = self.hmac_bytes(b"frasm-vin-v1", vin.as_bytes());
        let mut result = String::with_capacity(17);
        for &byte_value in digest.iter().take(17) {
            let alphabet_index = usize::from(byte_value) % VIN_ALPHABET.len();
            result.push(char::from(VIN_ALPHABET[alphabet_index]));
        }
        result
    }

    /// Produces a deterministic 15-digit numeric International Mobile Subscriber Identity (IMSI).
    fn pseudonymize_imsi(&self, imsi: &str) -> String {
        let digest = self.hmac_bytes(b"frasm-imsi-v1", imsi.as_bytes());
        let mut result = String::with_capacity(15);
        for &byte_value in &digest[..15] {
            let digit = char::from(b'0' + (byte_value % 10));
            result.push(digit);
        }
        result
    }

    /// Pseudonymizes an individual URI path segment as `seg-<6hex>`.
    fn pseudonymize_path_segment(&self, segment: &str) -> String {
        let digest = self.hmac_bytes(b"frasm-seg-v1", segment.as_bytes());
        format!("seg-{}", bytes_to_hex_lower(&digest[..3]))
    }

    /// Pseudonymizes a generic L7 identifier (call IDs, device names, topics, shares, filenames).
    fn pseudonymize_identifier(&self, domain_tag: &[u8], prefix: &str, value: &str) -> String {
        let digest = self.hmac_bytes(domain_tag, value.as_bytes());
        format!("{prefix}-{}", bytes_to_hex_lower(&digest[..4]))
    }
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

/// Returns `true` when an IPv4 address must remain verbatim (`0.0.0.0`, `255.255.255.255`, `127.0.0.0/8`, `224.0.0.0/4`).
fn is_preserved_ipv4(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    address.is_unspecified()
        || address.is_broadcast()
        || address.is_loopback()
        || (224..=239).contains(&octets[0])
}

/// Returns `true` when an IPv6 address must remain verbatim (`::`, `::1`, `ff00::/8`).
fn is_preserved_ipv6(address: Ipv6Addr) -> bool {
    address.is_unspecified() || address.is_loopback() || address.octets()[0] == 0xff
}

/// Returns `true` when an IP address belongs to a preserved special-purpose range.
fn is_preserved_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ipv4) => is_preserved_ipv4(ipv4),
        IpAddr::V6(ipv6) => is_preserved_ipv6(ipv6),
    }
}

/// Clamps anonymized unicast IPv4 outputs out of `0.0.0.0/8`, `127.0.0.0/8`, and `224.0.0.0/3`.
///
/// Adjusting only the top 4 MSBs of octet 0 guarantees `/8..=/32` subnet prefixes remain preserved.
fn clamp_ipv4_unicast(octets: &mut [u8; 4]) {
    if octets[0] == 0 {
        octets[0] = 0x10;
    } else if octets[0] == 127 {
        octets[0] = 0x6f;
    } else if octets[0] >= 224 {
        octets[0] &= 0xbf;
    }
}

/// Clamps anonymized unicast IPv6 outputs out of `::/16` and `ff00::/8`.
///
/// Adjusting only the top 8 bits keeps every `/8..=/128` subnet prefix consistent.
fn clamp_ipv6_unicast(octets: &mut [u8; 16]) {
    if octets[0] == 0x00 && octets[1] == 0x00 {
        octets[0] = 0x20;
    } else if octets[0] == 0xff {
        octets[0] = 0x3f;
    }
}

/// Returns `true` if all host bits after `prefix_len` are zero in an IPv4 address.
fn ipv4_host_bits_are_zero(address: Ipv4Addr, prefix_len: u8) -> bool {
    if prefix_len >= 32 {
        return true;
    }
    let host_mask = if prefix_len == 0 {
        u32::MAX
    } else {
        u32::MAX >> u32::from(prefix_len)
    };
    (u32::from_be_bytes(address.octets()) & host_mask) == 0
}

/// Zeroes all host bits after `prefix_len` in an IPv4 octet array.
fn mask_ipv4_host_bits(octets: &mut [u8; 4], prefix_len: u8) {
    if prefix_len >= 32 {
        return;
    }
    let network_mask = if prefix_len == 0 {
        0u32
    } else {
        u32::MAX << u32::from(32 - prefix_len)
    };
    *octets = (u32::from_be_bytes(*octets) & network_mask).to_be_bytes();
}

/// Returns `true` if all host bits after `prefix_len` are zero in an IPv6 address.
fn ipv6_host_bits_are_zero(address: Ipv6Addr, prefix_len: u8) -> bool {
    if prefix_len >= 128 {
        return true;
    }
    let host_mask = if prefix_len == 0 {
        u128::MAX
    } else {
        u128::MAX >> u32::from(prefix_len)
    };
    (u128::from_be_bytes(address.octets()) & host_mask) == 0
}

/// Zeroes all host bits after `prefix_len` in an IPv6 octet array.
fn mask_ipv6_host_bits(octets: &mut [u8; 16], prefix_len: u8) {
    if prefix_len >= 128 {
        return;
    }
    let network_mask = if prefix_len == 0 {
        0u128
    } else {
        u128::MAX << u32::from(128 - prefix_len)
    };
    *octets = (u128::from_be_bytes(*octets) & network_mask).to_be_bytes();
}

/// Parses a colon (`aa:bb:...`), hyphen (`aa-bb-...`), or Cisco dotted-quad (`aabb.ccdd.eeff`) MAC.
fn parse_mac_bytes(raw: &str) -> Option<[u8; 6]> {
    let hex_only: String = raw
        .chars()
        .filter(|character| !matches!(character, ':' | '-' | '.'))
        .collect();
    if hex_only.len() != 12
        || !hex_only
            .bytes()
            .all(|byte_val| byte_val.is_ascii_hexdigit())
    {
        return None;
    }
    let mut mac = [0u8; 6];
    for (slot, pair) in mac.iter_mut().zip(hex_only.as_bytes().as_chunks::<2>().0) {
        let pair_text = core::str::from_utf8(pair).ok()?;
        *slot = u8::from_str_radix(pair_text, 16).ok()?;
    }
    Some(mac)
}

/// Returns `true` when a MAC address is all-zero, broadcast, or multicast (I/G bit set).
fn is_preserved_mac(mac: [u8; 6]) -> bool {
    mac == [0; 6] || mac == [0xff; 6] || (mac[0] & 0x01) == 0x01
}

/// Returns `true` when `text` is a non-empty even-length ASCII hexadecimal string.
fn is_even_hex(text: &str) -> bool {
    !text.is_empty()
        && text.len().is_multiple_of(2)
        && text.bytes().all(|byte_val| byte_val.is_ascii_hexdigit())
}

/// Returns `true` when `token` carries a textual or literal modifier value (not punctuation/keyword).
fn is_value_token(token: Token<'_>) -> bool {
    matches!(
        token,
        Token::StringLit(_)
            | Token::Ident(_)
            | Token::IpAddress(_)
            | Token::MacAddress(_)
            | Token::OidStr(_)
    )
}

/// Returns `true` when `token` is a quoted string literal or bare identifier.
fn is_string_or_ident(token: Token<'_>) -> bool {
    matches!(token, Token::StringLit(_) | Token::Ident(_))
}

/// Decodes a token's logical string value, unescaping double-quoted string literals.
fn decode_token_text(token: Token<'_>, slice: &str) -> Option<String> {
    match token {
        Token::StringLit(_) => {
            let inner = slice.strip_prefix('"')?.strip_suffix('"')?;
            crate::parser::unescape_string(inner)
                .ok()
                .or_else(|| Some(inner.to_string()))
        }
        Token::Ident(_) | Token::IpAddress(_) | Token::MacAddress(_) | Token::OidStr(_) => {
            Some(slice.to_string())
        }
        _ => None,
    }
}

/// Formats `value` to match the lexical shape of `original_token` without breaking `.frasm` syntax.
fn format_replacement_token(original_token: Token<'_>, value: &str) -> String {
    if matches!(original_token, Token::StringLit(_)) {
        return format!("\"{}\"", escape_frasm_string(value));
    }
    if matches!(original_token, Token::IpAddress(_) | Token::MacAddress(_)) {
        return value.to_string();
    }
    let is_safe_ident = !value.is_empty()
        && value.as_bytes()[0].is_ascii_alphabetic()
        && value.bytes().all(|byte_val| {
            byte_val.is_ascii_alphanumeric() || byte_val == b'_' || byte_val == b'-'
        });
    if is_safe_ident && protocol_by_keyword(value).is_none() {
        value.to_string()
    } else {
        format!("\"{}\"", escape_frasm_string(value))
    }
}

/// Attempts to parse and anonymize a `<ip>/<prefix_len>` CIDR string.
fn try_anonymize_cidr(text: &str, engine: Option<&CryptoEngine>) -> Option<Option<String>> {
    let (ip_part, len_part) = text.split_once('/')?;
    let address = ip_part.parse::<IpAddr>().ok()?;
    let prefix_len = len_part.parse::<u8>().ok()?;
    let max_len = if address.is_ipv4() { 32 } else { 128 };
    if prefix_len > max_len {
        return None;
    }
    if is_preserved_ip(address) {
        return Some(None);
    }
    let Some(crypto) = engine else {
        return Some(Some(String::new()));
    };
    let mapped = match address {
        IpAddr::V4(ipv4) => {
            let mut octets = crypto.anonymize_ipv4(ipv4).octets();
            if ipv4_host_bits_are_zero(ipv4, prefix_len) {
                mask_ipv4_host_bits(&mut octets, prefix_len);
            }
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        IpAddr::V6(ipv6) => {
            let mut octets = crypto.anonymize_ipv6(ipv6).octets();
            if ipv6_host_bits_are_zero(ipv6, prefix_len) {
                mask_ipv6_host_bits(&mut octets, prefix_len);
            }
            IpAddr::V6(Ipv6Addr::from(octets))
        }
    };
    Some(Some(format!("{mapped}/{prefix_len}")))
}

/// Attempts to parse and anonymize `<ip>`, `<ipv4>:<port>`, or `[<ipv6>]:<port>` / `[<ipv6>]`.
///
/// Returns `None` if `text` is not an IP-valued form, `Some(None)` if it is a preserved special IP,
/// or `Some(Some(replacement))` when it should be counted and anonymized.
fn try_anonymize_ip_or_hostport(
    text: &str,
    engine: Option<&CryptoEngine>,
) -> Option<Option<String>> {
    if let Ok(address) = text.parse::<IpAddr>() {
        if is_preserved_ip(address) {
            return Some(None);
        }
        return Some(Some(engine.map_or_else(String::new, |crypto| {
            crypto.anonymize_ip(address).to_string()
        })));
    }

    if let Some(after_open) = text.strip_prefix('[')
        && let Some((host_part, remainder)) = after_open.split_once(']')
        && let Ok(ipv6) = host_part.parse::<Ipv6Addr>()
        && (remainder.is_empty()
            || remainder
                .strip_prefix(':')
                .is_some_and(|port| !port.is_empty() && port.bytes().all(|ch| ch.is_ascii_digit())))
    {
        if is_preserved_ipv6(ipv6) {
            return Some(None);
        }
        return Some(Some(engine.map_or_else(String::new, |crypto| {
            format!("[{}]{remainder}", crypto.anonymize_ipv6(ipv6))
        })));
    }

    if let Some((host_part, port_part)) = text.rsplit_once(':')
        && !port_part.is_empty()
        && port_part.bytes().all(|ch| ch.is_ascii_digit())
        && let Ok(ipv4) = host_part.parse::<Ipv4Addr>()
    {
        if is_preserved_ipv4(ipv4) {
            return Some(None);
        }
        return Some(Some(engine.map_or_else(String::new, |crypto| {
            format!("{}:{port_part}", crypto.anonymize_ipv4(ipv4))
        })));
    }

    None
}

/// Attempts to parse and anonymize a 6-octet Beckhoff AMS NetID (`a.b.c.d.e.f`).
fn try_anonymize_ams_netid(text: &str, engine: Option<&CryptoEngine>) -> Option<Option<String>> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() != 6 {
        return None;
    }
    let ipv4_text = parts[..4].join(".");
    let address = ipv4_text.parse::<Ipv4Addr>().ok()?;
    let tail_ok = parts[4..].iter().all(|part| part.parse::<u8>().is_ok());
    if !tail_ok {
        return None;
    }
    if is_preserved_ipv4(address) {
        return Some(None);
    }
    let replacement = engine.map_or_else(String::new, |crypto| {
        format!(
            "{}.{}.{}",
            crypto.anonymize_ipv4(address),
            parts[4],
            parts[5]
        )
    });
    Some(Some(replacement))
}

/// Transforms a DNS-family `rdata` value, routing IPs to Category 1 and domain/MX values to Category 3.
fn transform_dns_rdata(
    text: &str,
    options: &ConfidentialOptions,
    engine: Option<&CryptoEngine>,
) -> Option<(ConfidentialCategory, Option<String>)> {
    if let Some(ip_result) = try_anonymize_ip_or_hostport(text, engine) {
        return ip_result.map(|mapped| {
            (
                ConfidentialCategory::Ip,
                options.obfuscate_ips.then_some(mapped),
            )
        });
    }
    let mut split_iter = text.split_whitespace();
    if let (Some(pref), Some(target), None) =
        (split_iter.next(), split_iter.next(), split_iter.next())
        && pref.parse::<u16>().is_ok()
    {
        let mapped = engine.map(|crypto| format!("{pref} {}", crypto.pseudonymize_domain(target)));
        return Some((
            ConfidentialCategory::NamesAndIds,
            options.obfuscate_names_and_ids.then_some(mapped).flatten(),
        ));
    }
    let mapped = engine.map(|crypto| {
        if text.contains('.') && !text.contains(' ') {
            crypto.pseudonymize_domain(text)
        } else {
            crypto.pseudonymize_identifier(b"frasm-rdata-v1", "val", text)
        }
    });
    Some((
        ConfidentialCategory::NamesAndIds,
        options.obfuscate_names_and_ids.then_some(mapped).flatten(),
    ))
}

/// Redacts query parameter values in `query` while preserving parameter keys and `&` separators.
fn redact_query_string(query: &str) -> String {
    let mut parts = Vec::new();
    for pair in query.split('&') {
        if let Some((param_name, _)) = pair.split_once('=') {
            parts.push(format!("{param_name}=REDACTED"));
        } else if !pair.is_empty() {
            parts.push(String::from("REDACTED"));
        }
    }
    parts.join("&")
}

/// Transforms a path, query, and optional fragment while preserving leading `/` structure.
fn pseudonymize_path_and_query(
    path_and_query: &str,
    engine: Option<&CryptoEngine>,
) -> (bool, String) {
    let (before_frag, fragment_opt) = match path_and_query.split_once('#') {
        Some((head, frag)) => (head, Some(frag)),
        None => (path_and_query, None),
    };
    let (path_part, query_opt) = match before_frag.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (before_frag, None),
    };

    let has_non_empty_segment = path_part.split('/').any(|segment| !segment.is_empty());
    let has_query = query_opt.is_some_and(|query| !query.is_empty());
    let has_frag = fragment_opt.is_some_and(|frag| !frag.is_empty());
    if !has_non_empty_segment && !has_query && !has_frag {
        return (false, path_and_query.to_string());
    }
    let Some(crypto) = engine else {
        return (true, String::new());
    };

    let mut rebuilt = String::with_capacity(path_and_query.len() + 16);
    if has_non_empty_segment {
        let segments: Vec<&str> = path_part.split('/').collect();
        for (index, segment) in segments.iter().enumerate() {
            if index > 0 {
                rebuilt.push('/');
            }
            if !segment.is_empty() {
                rebuilt.push_str(&crypto.pseudonymize_path_segment(segment));
            }
        }
    } else {
        rebuilt.push_str(path_part);
    }

    if let Some(query) = query_opt {
        rebuilt.push('?');
        rebuilt.push_str(&redact_query_string(query));
    }
    if fragment_opt.is_some() {
        rebuilt.push_str("#redacted");
    }
    (true, rebuilt)
}

/// Transforms a URL host authority (`host`, `host:port`, `[ipv6]:port`, optionally `user@host`).
fn transform_url_authority(
    authority: &str,
    options: &ConfidentialOptions,
    engine: Option<&CryptoEngine>,
) -> (bool, bool, String) {
    let (userinfo_opt, hostport) = match authority.rsplit_once('@') {
        Some((userinfo, rest)) => (Some(userinfo), rest),
        None => (None, authority),
    };

    let mut touched_ip = false;
    let mut touched_name = userinfo_opt.is_some();

    let new_hostport = if let Some(ip_match) = try_anonymize_ip_or_hostport(hostport, engine) {
        match ip_match {
            Some(mapped) => {
                touched_ip = true;
                if options.obfuscate_ips {
                    mapped
                } else {
                    hostport.to_string()
                }
            }
            None => hostport.to_string(),
        }
    } else if !hostport.is_empty() {
        touched_name = true;
        if options.obfuscate_names_and_ids {
            match engine {
                Some(crypto) => {
                    if let Some((host, port)) = hostport.rsplit_once(':')
                        && !port.is_empty()
                        && port.bytes().all(|ch| ch.is_ascii_digit())
                        && !host.contains(':')
                    {
                        format!("{}:{port}", crypto.pseudonymize_domain(host))
                    } else {
                        crypto.pseudonymize_domain(hostport)
                    }
                }
                None => String::new(),
            }
        } else {
            hostport.to_string()
        }
    } else {
        String::new()
    };

    let rebuilt = if let Some(userinfo) = userinfo_opt {
        let new_user = if options.obfuscate_names_and_ids {
            "redacted"
        } else {
            userinfo
        };
        format!("{new_user}@{new_hostport}")
    } else {
        new_hostport
    };

    (touched_ip, touched_name, rebuilt)
}

/// Transforms a `sip:`/`sips:` URI (optionally inside `<...>` with trailing `;params`).
fn transform_sip_value(
    text: &str,
    options: &ConfidentialOptions,
    engine: Option<&CryptoEngine>,
) -> (bool, bool, String) {
    let trimmed = text.trim();
    if let Some((leading, rest)) = trimmed.split_once('<')
        && let Some((inside_uri, trailing)) = rest.split_once('>')
    {
        let (ip_hit, name_hit, new_uri) = transform_sip_uri_core(inside_uri, options, engine);
        let new_leading = if !leading.trim().is_empty() {
            if options.obfuscate_names_and_ids {
                "\"redacted\" "
            } else {
                leading
            }
        } else {
            leading
        };
        let extra_name = !leading.trim().is_empty();
        let rebuilt = format!("{new_leading}<{new_uri}>{trailing}");
        return (ip_hit, name_hit || extra_name, rebuilt);
    }

    if trimmed.to_ascii_lowercase().starts_with("sip:")
        || trimmed.to_ascii_lowercase().starts_with("sips:")
    {
        return transform_sip_uri_core(trimmed, options, engine);
    }

    // `via` headers (e.g., `SIP/2.0/UDP 10.1.2.3:5060;branch=...`) or bare `callid` strings.
    let mut touched_ip = false;
    let mut touched_name = false;
    let mut output_parts = Vec::new();
    for part in trimmed.split_whitespace() {
        let (main_part, param_suffix) = match part.split_once(';') {
            Some((main, params)) => (main, Some(params)),
            None => (part, None),
        };
        if let Some(ip_match) = try_anonymize_ip_or_hostport(main_part, engine) {
            let replaced = match ip_match {
                Some(mapped) => {
                    touched_ip = true;
                    if options.obfuscate_ips {
                        mapped
                    } else {
                        main_part.to_string()
                    }
                }
                None => main_part.to_string(),
            };
            match param_suffix {
                Some(params) => output_parts.push(format!("{replaced};{params}")),
                None => output_parts.push(replaced),
            }
        } else if main_part.starts_with("SIP/") {
            output_parts.push(part.to_string());
        } else if let Some((left, right)) = main_part.split_once('@') {
            touched_name = true;
            let new_left = if options.obfuscate_names_and_ids {
                engine
                    .map(|crypto| crypto.pseudonymize_identifier(b"frasm-sip-id-v1", "id", left))
                    .unwrap_or_default()
            } else {
                left.to_string()
            };
            let new_right = if let Some(ip_match) = try_anonymize_ip_or_hostport(right, engine) {
                match ip_match {
                    Some(mapped) => {
                        touched_ip = true;
                        if options.obfuscate_ips {
                            mapped
                        } else {
                            right.to_string()
                        }
                    }
                    None => right.to_string(),
                }
            } else if options.obfuscate_names_and_ids {
                engine
                    .map(|crypto| crypto.pseudonymize_domain(right))
                    .unwrap_or_default()
            } else {
                right.to_string()
            };
            match param_suffix {
                Some(params) => output_parts.push(format!("{new_left}@{new_right};{params}")),
                None => output_parts.push(format!("{new_left}@{new_right}")),
            }
        } else if main_part.contains('.') {
            touched_name = true;
            let replaced = if options.obfuscate_names_and_ids {
                engine
                    .map(|crypto| crypto.pseudonymize_domain(main_part))
                    .unwrap_or_default()
            } else {
                main_part.to_string()
            };
            match param_suffix {
                Some(params) => output_parts.push(format!("{replaced};{params}")),
                None => output_parts.push(replaced),
            }
        } else {
            touched_name = true;
            let replaced = if options.obfuscate_names_and_ids {
                engine
                    .map(|crypto| crypto.pseudonymize_identifier(b"frasm-sip-v1", "sip", main_part))
                    .unwrap_or_default()
            } else {
                main_part.to_string()
            };
            match param_suffix {
                Some(params) => output_parts.push(format!("{replaced};{params}")),
                None => output_parts.push(replaced),
            }
        }
    }

    (touched_ip, touched_name, output_parts.join(" "))
}

/// Transforms the core `sip:user@host:port;params` portion of a SIP URI.
fn transform_sip_uri_core(
    uri: &str,
    options: &ConfidentialOptions,
    engine: Option<&CryptoEngine>,
) -> (bool, bool, String) {
    let Some((scheme, after_scheme)) = uri.split_once(':') else {
        return (false, false, uri.to_string());
    };
    let (main_part, params_opt) = match after_scheme.split_once(';') {
        Some((main, params)) => (main, Some(params)),
        None => (after_scheme, None),
    };
    let (user_opt, hostport) = match main_part.rsplit_once('@') {
        Some((user, host)) => (Some(user), host),
        None => (None, main_part),
    };

    let mut touched_ip = false;
    let mut touched_name = user_opt.is_some();

    let new_user = user_opt.map(|user| {
        if options.obfuscate_names_and_ids {
            engine
                .map(|crypto| crypto.pseudonymize_identifier(b"frasm-sip-usr-v1", "usr", user))
                .unwrap_or_default()
        } else {
            user.to_string()
        }
    });

    let new_hostport = if let Some(ip_match) = try_anonymize_ip_or_hostport(hostport, engine) {
        match ip_match {
            Some(mapped) => {
                touched_ip = true;
                if options.obfuscate_ips {
                    mapped
                } else {
                    hostport.to_string()
                }
            }
            None => hostport.to_string(),
        }
    } else if !hostport.is_empty() {
        touched_name = true;
        if options.obfuscate_names_and_ids {
            match engine {
                Some(crypto) => {
                    if let Some((host, port)) = hostport.rsplit_once(':')
                        && !port.is_empty()
                        && port.bytes().all(|ch| ch.is_ascii_digit())
                        && !host.contains(':')
                    {
                        format!("{}:{port}", crypto.pseudonymize_domain(host))
                    } else {
                        crypto.pseudonymize_domain(hostport)
                    }
                }
                None => String::new(),
            }
        } else {
            hostport.to_string()
        }
    } else {
        String::new()
    };

    let mut rebuilt = String::with_capacity(uri.len() + 16);
    rebuilt.push_str(scheme);
    rebuilt.push(':');
    if let Some(user) = new_user {
        rebuilt.push_str(&user);
        rebuilt.push('@');
    }
    rebuilt.push_str(&new_hostport);
    if let Some(params) = params_opt {
        rebuilt.push(';');
        rebuilt.push_str(params);
    }
    (touched_ip, touched_name, rebuilt)
}

/// Transforms a URL (`scheme://authority/path?query`) or origin-form URI (`/path?query`).
fn transform_uri_or_url(
    text: &str,
    options: &ConfidentialOptions,
    engine: Option<&CryptoEngine>,
) -> (bool, bool, String) {
    let lowered = text.to_ascii_lowercase();
    if lowered.starts_with("sip:") || lowered.starts_with("sips:") {
        return transform_sip_uri_core(text, options, engine);
    }
    if let Some((scheme, after_scheme)) = text.split_once("://") {
        let (authority, path_and_query) = match after_scheme.find('/') {
            Some(slash_index) => (&after_scheme[..slash_index], &after_scheme[slash_index..]),
            None => (after_scheme, ""),
        };
        let (ip_hit, name_hit, new_authority) = transform_url_authority(authority, options, engine);
        let (path_hit, new_path) = if path_and_query.is_empty() {
            (false, String::new())
        } else if options.obfuscate_names_and_ids {
            pseudonymize_path_and_query(path_and_query, engine)
        } else {
            (
                pseudonymize_path_and_query(path_and_query, None).0,
                path_and_query.to_string(),
            )
        };
        let rebuilt = format!("{scheme}://{new_authority}{new_path}");
        return (ip_hit, name_hit || path_hit, rebuilt);
    }

    if text.starts_with('/') {
        let (path_hit, new_path) = if options.obfuscate_names_and_ids {
            pseudonymize_path_and_query(text, engine)
        } else {
            (pseudonymize_path_and_query(text, None).0, text.to_string())
        };
        return (false, path_hit, new_path);
    }

    let (path_hit, new_value) = if options.obfuscate_names_and_ids {
        pseudonymize_path_and_query(text, engine)
    } else {
        (pseudonymize_path_and_query(text, None).0, text.to_string())
    };
    (false, path_hit, new_value)
}

/// Returns `true` when an HTTP or SIP header name carries credentials, cookies, tokens, API keys, or session IDs.
fn is_sensitive_header_name(header_name: &str) -> bool {
    let lowered = header_name.trim().to_ascii_lowercase();
    matches!(
        lowered.as_str(),
        "authorization"
            | "proxy-authorization"
            | "www-authenticate"
            | "proxy-authenticate"
            | "cookie"
            | "set-cookie"
            | "x-auth-token"
            | "x-api-key"
            | "api-key"
            | "apikey"
            | "x-access-token"
            | "x-csrf-token"
            | "x-session-id"
            | "session"
            | "session-id"
            | "token"
            | "auth-token"
    ) || lowered.contains("auth")
        || lowered.contains("cookie")
        || lowered.contains("token")
        || lowered.contains("api-key")
        || lowered.contains("apikey")
        || lowered.contains("session")
        || lowered.contains("secret")
        || lowered.contains("password")
        || lowered.contains("credential")
        || lowered == "key"
        || lowered.ends_with("-key")
}

/// Computes the removal byte range for a Category 5 clause, collapsing adjacent horizontal whitespace.
fn compute_cut_span(source: &str, clause_start: usize, clause_end: usize) -> (usize, usize) {
    let bytes = source.as_bytes();
    let mut line_start = clause_start;
    while line_start > 0 && bytes[line_start - 1] != b'\n' && bytes[line_start - 1] != b'\r' {
        line_start -= 1;
    }
    let prefix_before_clause = &bytes[line_start..clause_start];
    let has_content_before = prefix_before_clause
        .iter()
        .any(|byte_val| !matches!(byte_val, b' ' | b'\t'));

    if has_content_before {
        let mut adjusted_start = clause_start;
        while adjusted_start > line_start && matches!(bytes[adjusted_start - 1], b' ' | b'\t') {
            adjusted_start -= 1;
        }
        (adjusted_start, clause_end)
    } else {
        let mut adjusted_end = clause_end;
        while adjusted_end < bytes.len() && matches!(bytes[adjusted_end], b' ' | b'\t') {
            adjusted_end += 1;
        }
        (clause_start, adjusted_end)
    }
}

/// Tracks block-level lexical scope while scanning a `.frasm` program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockKind {
    /// Outside any top-level block.
    TopLevel,
    /// Inside `host <ident> { ... }`.
    Host,
    /// Inside `flow <ident>(...) { ... }` or `compile { ... }` (including nested `repeat` blocks).
    Statements,
}

/// Records an edit for a single token value when `category` is enabled in `options`.
fn push_value_edit(
    edits: &mut Vec<TextEdit>,
    inventory: &mut ConfidentialInventory,
    options: &ConfidentialOptions,
    category: ConfidentialCategory,
    token: Token<'_>,
    span: &core::ops::Range<usize>,
    replacement_value: Option<String>,
) {
    inventory.record(category);
    if options.is_enabled(category)
        && let Some(new_text) = replacement_value
    {
        edits.push(TextEdit {
            start: span.start,
            end: span.end,
            replacement: format_replacement_token(token, &new_text),
        });
    }
}

/// Records a Category 5 cut edit for `clause_start..clause_end`.
fn push_cut_edit(
    source: &str,
    edits: &mut Vec<TextEdit>,
    inventory: &mut ConfidentialInventory,
    options: &ConfidentialOptions,
    clause_start: usize,
    clause_end: usize,
) {
    inventory.record(ConfidentialCategory::PayloadsAndBodies);
    if options.cut_payloads_and_bodies {
        let (cut_start, cut_end) = compute_cut_span(source, clause_start, clause_end);
        edits.push(TextEdit {
            start: cut_start,
            end: cut_end,
            replacement: String::new(),
        });
    }
}

/// Returns the L2 discovery TLV byte cap for `(protocol, keyword)`, or `None` if not an L2 discovery field.
fn l2_discovery_limit(protocol: Protocol, keyword: &str) -> Option<usize> {
    match (protocol, keyword) {
        (Protocol::Lldp, "chassisid" | "portid") => Some(510),
        (Protocol::Lldp, "sysname" | "sysdesc") => Some(511),
        (Protocol::Cdp, "deviceid" | "portid" | "swversion" | "platform")
        | (Protocol::Udld, "deviceid" | "portid")
        | (Protocol::Vtp, "domain")
        | (Protocol::Dtp, "domain" | "neighbor")
        | (Protocol::Eapol, "identity")
        | (Protocol::Isis, "sysid" | "hostname")
        | (Protocol::Pppoe, "servicename" | "acname" | "hostuniq" | "accookie")
        | (Protocol::Cfm, "maid")
        | (Protocol::Goose | Protocol::Rgoose, "gocbref" | "datset" | "goid")
        | (Protocol::Sv, "svid" | "datset") => Some(MAX_L2_DISCOVERY_BYTES),
        _ => None,
    }
}

/// Returns `true` when `(protocol, keyword)` is a Category 4 field whose value is redacted to a constant or HMAC hex.
fn credential_replacement_mode(protocol: Protocol, keyword: &str) -> Option<CredentialMode> {
    match (protocol, keyword) {
        (Protocol::Snmp1 | Protocol::Snmp2, "community")
        | (Protocol::Snmp3, "user" | "contextname")
        | (Protocol::Radius, "user")
        | (Protocol::Tacacs, "user" | "data")
        | (Protocol::Diameter, "user")
        | (Protocol::Kerberos, "realm" | "cname" | "sname")
        | (Protocol::Ntlm, "domain" | "user" | "workstation")
        | (Protocol::Socks, "user" | "password")
        | (Protocol::Ftp, "arg" | "reply")
        | (Protocol::Smtp, "param" | "reply")
        | (Protocol::Imap | Protocol::Pop3, "arg" | "response")
        | (Protocol::Irc, "nick" | "param")
        | (Protocol::Mysql | Protocol::Postgres | Protocol::Mssql, "user" | "db")
        | (Protocol::Mongodb, "db" | "collection" | "filter")
        | (Protocol::Redis, "key" | "args" | "value")
        | (Protocol::Memcached, "key" | "value")
        | (Protocol::P9, "uname")
        | (Protocol::Rdp, "cookie")
        | (Protocol::Hsrp | Protocol::Glbp, "auth") => Some(CredentialMode::Literal("REDACTED")),
        (Protocol::Smtp, "ehlo" | "helo") => Some(CredentialMode::QuotedOnlyLiteral("REDACTED")),
        (Protocol::Smtp, "mailfrom" | "rcptto") => {
            Some(CredentialMode::QuotedOnlyLiteral("redacted@example.com"))
        }
        (Protocol::Ldap, "basedn") => Some(CredentialMode::Literal("dc=redacted")),
        (Protocol::Ldap, "filter") => Some(CredentialMode::Literal("(objectClass=*)")),
        (Protocol::Snmp3, "engineid") => Some(CredentialMode::HexOrFallback("8000000001")),
        (Protocol::Rtps, "guidprefix") => Some(CredentialMode::FixedHex(12)),
        (Protocol::Ntlm, "nonce") => Some(CredentialMode::HexOrFallback("0000000000000000")),
        (Protocol::Mka, "ckn") | (Protocol::Dtls, "cookie") => Some(CredentialMode::SameLengthHex),
        (Protocol::Ssh, "cookie") | (Protocol::Quic, "token") => {
            Some(CredentialMode::HexIfHexElseLiteral("REDACTED"))
        }
        _ => None,
    }
}

/// Replacement strategy for Category 4 credential and cryptographic token modifiers.
#[derive(Debug, Clone, Copy)]
enum CredentialMode {
    /// Always replace a string or identifier value with the provided static string.
    Literal(&'static str),
    /// Replace only when the following token is a quoted `Token::StringLit` (protects bare flags).
    QuotedOnlyLiteral(&'static str),
    /// Replace even-length hex with matching-length lowercase HMAC hex, or fall back to a valid hex literal.
    HexOrFallback(&'static str),
    /// Replace with an exact fixed byte-length lowercase HMAC hex string.
    FixedHex(usize),
    /// Replace even-length hex with matching-length lowercase HMAC hex.
    SameLengthHex,
    /// Preserve exact byte-length hex if the input is even-length hex, otherwise emit the static string.
    HexIfHexElseLiteral(&'static str),
}

/// Returns `true` when `(protocol, keyword)` is a Category 5 free-text body/message/SQL/error modifier.
fn is_cut_body_keyword(protocol: Protocol, keyword: &str) -> bool {
    matches!(
        (protocol, keyword),
        (
            Protocol::Http | Protocol::Sip | Protocol::Smtp | Protocol::Netconf | Protocol::Mgcp,
            "body"
        ) | (Protocol::Syslog | Protocol::Irc, "msg")
            | (Protocol::Smpp, "message")
            | (Protocol::Telnet, "data")
            | (
                Protocol::Mysql | Protocol::Postgres | Protocol::Mssql | Protocol::Tns,
                "sql"
            )
            | (Protocol::Cql, "query")
            | (
                Protocol::Tftp | Protocol::Rpkirtr | Protocol::Mongodb,
                "errmsg"
            )
    )
}

/// Scans `tokens` from `source` to tally the inventory and collect non-overlapping [`TextEdit`] items.
fn collect_confidential_edits(
    frasm_source: &str,
    options: &ConfidentialOptions,
    compute_replacements: bool,
) -> Result<(ConfidentialInventory, Vec<TextEdit>), CompilerError> {
    let tokens: Vec<SpannedSliceToken<'_>> = lex_with_slices(frasm_source)?;
    let engine = compute_replacements.then(|| CryptoEngine::new(options.key));
    let mut inventory = ConfidentialInventory::default();
    let mut edits: Vec<TextEdit> = Vec::new();

    let mut block_kind = BlockKind::TopLevel;
    let mut pending_block = BlockKind::TopLevel;
    let mut brace_depth = 0usize;
    let mut active_protocol: Option<Protocol> = None;
    let mut expecting_callee = false;
    let mut expecting_protocol = false;

    let mut index = 0usize;
    while index < tokens.len() {
        let (token, ref span, slice) = tokens[index];

        match token {
            Token::Host if block_kind == BlockKind::TopLevel => {
                pending_block = BlockKind::Host;
                index += 1;
                continue;
            }
            Token::Flow | Token::Compile if block_kind == BlockKind::TopLevel => {
                pending_block = BlockKind::Statements;
                index += 1;
                continue;
            }
            Token::LBrace => {
                brace_depth += 1;
                if brace_depth == 1 {
                    block_kind = pending_block;
                    pending_block = BlockKind::TopLevel;
                }
                active_protocol = None;
                expecting_callee = false;
                expecting_protocol = false;
                index += 1;
                continue;
            }
            Token::RBrace => {
                brace_depth = brace_depth.saturating_sub(1);
                if brace_depth == 0 {
                    block_kind = BlockKind::TopLevel;
                }
                active_protocol = None;
                expecting_callee = false;
                expecting_protocol = false;
                index += 1;
                continue;
            }
            _ => {}
        }

        if block_kind == BlockKind::Host {
            handle_host_block_token(
                token,
                span,
                slice,
                options,
                engine.as_ref(),
                &mut inventory,
                &mut edits,
            );
            index += 1;
            continue;
        }

        if block_kind != BlockKind::Statements {
            index += 1;
            continue;
        }

        if matches!(token, Token::LeftArrow | Token::RightArrow) {
            active_protocol = None;
            expecting_callee = true;
            expecting_protocol = false;
            index += 1;
            continue;
        }

        if expecting_callee {
            expecting_callee = false;
            expecting_protocol = true;
            index += 1;
            continue;
        }

        if expecting_protocol {
            expecting_protocol = false;
            if !is_value_token(token)
                && let Some(meta) = protocol_by_keyword(slice)
            {
                active_protocol = Some(meta.protocol);
                index += 1;
                continue;
            }
        }

        // Category 5 universal clauses: `comment`, `payload`, `hexpayload`.
        if matches!(token, Token::Comment | Token::Payload | Token::HexPayload)
            && let Some((val_tok, val_span, _)) = tokens.get(index + 1)
            && is_value_token(*val_tok)
        {
            push_cut_edit(
                frasm_source,
                &mut edits,
                &mut inventory,
                options,
                span.start,
                val_span.end,
            );
            index += 2;
            continue;
        }

        // Category 4 universal TCP hex options: `tcpao`, `mptcp`, `tfo`, `tcpmd5`.
        if matches!(
            token,
            Token::TcpAo | Token::Mptcp | Token::Tfo | Token::TcpMd5
        ) && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
            && is_string_or_ident(*val_tok)
        {
            let replacement = if compute_replacements {
                decode_token_text(*val_tok, val_slice).map(|raw| {
                    let byte_len = if is_even_hex(&raw) {
                        (raw.len() / 2).max(1)
                    } else {
                        16
                    };
                    engine
                        .as_ref()
                        .map(|crypto| {
                            crypto.hmac_hex(b"frasm-tcp-opt-v1", raw.as_bytes(), byte_len)
                        })
                        .unwrap_or_default()
                })
            } else {
                None
            };
            push_value_edit(
                &mut edits,
                &mut inventory,
                options,
                ConfidentialCategory::Credentials,
                *val_tok,
                val_span,
                replacement,
            );
            index += 2;
            continue;
        }

        // Skip `dhcp subnetmask <ip>` and SNMP OIDs shaped like IPv4 literals.
        if matches!(
            token,
            Token::SubnetMask | Token::Oid | Token::Enterprise | Token::OidVal
        ) && let Some((next_tok, _, _)) = tokens.get(index + 1)
            && matches!(
                next_tok,
                Token::IpAddress(_) | Token::OidStr(_) | Token::StringLit(_)
            )
        {
            index += 2;
            continue;
        }

        // Protocol-scoped handling.
        if let Some(protocol) = active_protocol
            && !is_value_token(token)
            && let Some(consumed) = handle_protocol_modifier(
                frasm_source,
                protocol,
                &tokens,
                index,
                options,
                engine.as_ref(),
                &mut inventory,
                &mut edits,
            )
        {
            index += consumed;
            continue;
        }

        // Standalone IP and MAC literals anywhere in a statement.
        if matches!(token, Token::IpAddress(_)) {
            if let Ok(address) = slice.parse::<IpAddr>()
                && !is_preserved_ip(address)
            {
                let replacement = engine
                    .as_ref()
                    .map(|crypto| crypto.anonymize_ip(address).to_string());
                push_value_edit(
                    &mut edits,
                    &mut inventory,
                    options,
                    ConfidentialCategory::Ip,
                    token,
                    span,
                    replacement,
                );
            }
            index += 1;
            continue;
        }

        if matches!(token, Token::MacAddress(_)) {
            if let Some(mac) = parse_mac_bytes(slice)
                && !is_preserved_mac(mac)
            {
                let replacement = engine
                    .as_ref()
                    .map(|crypto| format_mac_lower(crypto.anonymize_unicast_mac(mac)));
                push_value_edit(
                    &mut edits,
                    &mut inventory,
                    options,
                    ConfidentialCategory::MacAndL2,
                    token,
                    span,
                    replacement,
                );
            }
            index += 1;
            continue;
        }

        index += 1;
    }

    Ok((inventory, edits))
}

/// Handles IP and MAC literals inside a `host <ident> { ... }` declaration block.
fn handle_host_block_token(
    token: Token<'_>,
    span: &core::ops::Range<usize>,
    slice: &str,
    options: &ConfidentialOptions,
    engine: Option<&CryptoEngine>,
    inventory: &mut ConfidentialInventory,
    edits: &mut Vec<TextEdit>,
) {
    match token {
        Token::IpAddress(_) => {
            if let Ok(address) = slice.parse::<IpAddr>()
                && !is_preserved_ip(address)
            {
                let replacement = engine.map(|crypto| crypto.anonymize_ip(address).to_string());
                push_value_edit(
                    edits,
                    inventory,
                    options,
                    ConfidentialCategory::Ip,
                    token,
                    span,
                    replacement,
                );
            }
        }
        Token::MacAddress(_) => {
            if let Some(mac) = parse_mac_bytes(slice)
                && !is_preserved_mac(mac)
            {
                let replacement =
                    engine.map(|crypto| format_mac_lower(crypto.anonymize_unicast_mac(mac)));
                push_value_edit(
                    edits,
                    inventory,
                    options,
                    ConfidentialCategory::MacAndL2,
                    token,
                    span,
                    replacement,
                );
            }
        }
        _ => {}
    }
}

/// Handles a single protocol-scoped modifier at `tokens[index]`, returning how many tokens were consumed.
#[allow(clippy::too_many_arguments)]
fn handle_protocol_modifier(
    frasm_source: &str,
    protocol: Protocol,
    tokens: &[SpannedSliceToken<'_>],
    index: usize,
    options: &ConfidentialOptions,
    engine: Option<&CryptoEngine>,
    inventory: &mut ConfidentialInventory,
    edits: &mut Vec<TextEdit>,
) -> Option<usize> {
    let (_, ref kw_span, keyword) = tokens[index];

    // SNMPv1..v3 `varbind <oid> string "<value>"` (Category 5); skip `<oid>` for other varbind types.
    if matches!(
        protocol,
        Protocol::Snmp1 | Protocol::Snmp2 | Protocol::Snmp3
    ) && keyword == "varbind"
        && let Some((oid_tok, _, _)) = tokens.get(index + 1)
        && matches!(
            oid_tok,
            Token::OidStr(_) | Token::IpAddress(_) | Token::StringLit(_)
        )
    {
        if let Some((Token::StringVal, _, _)) = tokens.get(index + 2)
            && let Some((val_tok, val_span, _)) = tokens.get(index + 3)
            && matches!(val_tok, Token::StringLit(_))
        {
            push_cut_edit(
                frasm_source,
                edits,
                inventory,
                options,
                kw_span.start,
                val_span.end,
            );
            return Some(4);
        }
        return Some(2);
    }

    // SNMPv3 `auth <alg> "<password>"` and `priv <alg> "<password>"` (preserve `<alg>`).
    if protocol == Protocol::Snmp3
        && matches!(keyword, "auth" | "priv")
        && let Some((alg_tok, _, _)) = tokens.get(index + 1)
        && !is_value_token(*alg_tok)
        && let Some((pw_tok, pw_span, _)) = tokens.get(index + 2)
        && matches!(pw_tok, Token::StringLit(_))
    {
        let replacement = engine.map(|_| String::from("REDACTED1234"));
        push_value_edit(
            edits,
            inventory,
            options,
            ConfidentialCategory::Credentials,
            *pw_tok,
            pw_span,
            replacement,
        );
        return Some(3);
    }

    // HTTP and SIP `header "<name>" "<value>"` (redact sensitive credential/cookie/token/key/session headers).
    if matches!(protocol, Protocol::Http | Protocol::Sip)
        && keyword == "header"
        && let Some((name_tok, _, name_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*name_tok)
        && let Some((val_tok, val_span, _)) = tokens.get(index + 2)
        && is_string_or_ident(*val_tok)
    {
        if let Some(header_name) = decode_token_text(*name_tok, name_slice)
            && is_sensitive_header_name(&header_name)
        {
            let replacement = engine.map(|_| String::from("REDACTED"));
            push_value_edit(
                edits,
                inventory,
                options,
                ConfidentialCategory::Credentials,
                *val_tok,
                val_span,
                replacement,
            );
        }
        return Some(3);
    }

    // Category 5 protocol-scoped free-text modifiers.
    if is_cut_body_keyword(protocol, keyword)
        && let Some((val_tok, val_span, _)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
    {
        push_cut_edit(
            frasm_source,
            edits,
            inventory,
            options,
            kw_span.start,
            val_span.end,
        );
        return Some(2);
    }

    // Category 2 L2 discovery string modifiers.
    if let Some(max_bytes) = l2_discovery_limit(protocol, keyword)
        && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
    {
        let replacement = engine.and_then(|crypto| {
            decode_token_text(*val_tok, val_slice)
                .map(|raw| crypto.pseudonymize_l2_value(&raw, max_bytes))
        });
        push_value_edit(
            edits,
            inventory,
            options,
            ConfidentialCategory::MacAndL2,
            *val_tok,
            val_span,
            replacement,
        );
        return Some(2);
    }

    // Category 4 protocol-scoped credentials & hex-validated secret fields.
    if let Some(mode) = credential_replacement_mode(protocol, keyword)
        && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
    {
        let matches_shape = match mode {
            CredentialMode::QuotedOnlyLiteral(_) => matches!(val_tok, Token::StringLit(_)),
            _ => is_string_or_ident(*val_tok),
        };
        if matches_shape {
            let replacement = match (engine, mode) {
                (None, _) => None,
                (
                    Some(_),
                    CredentialMode::Literal(text) | CredentialMode::QuotedOnlyLiteral(text),
                ) => Some(text.to_string()),
                (Some(crypto), CredentialMode::HexOrFallback(fallback)) => {
                    decode_token_text(*val_tok, val_slice).map(|raw| {
                        if is_even_hex(&raw) {
                            crypto.hmac_hex(b"frasm-cred-hex-v1", raw.as_bytes(), raw.len() / 2)
                        } else {
                            fallback.to_string()
                        }
                    })
                }
                (Some(crypto), CredentialMode::FixedHex(byte_len)) => {
                    decode_token_text(*val_tok, val_slice)
                        .map(|raw| crypto.hmac_hex(b"frasm-cred-hex-v1", raw.as_bytes(), byte_len))
                }
                (Some(crypto), CredentialMode::SameLengthHex) => {
                    decode_token_text(*val_tok, val_slice).map(|raw| {
                        let byte_len = if is_even_hex(&raw) {
                            (raw.len() / 2).max(1)
                        } else {
                            8
                        };
                        crypto.hmac_hex(b"frasm-cred-hex-v1", raw.as_bytes(), byte_len)
                    })
                }
                (Some(crypto), CredentialMode::HexIfHexElseLiteral(text)) => {
                    decode_token_text(*val_tok, val_slice).map(|raw| {
                        if is_even_hex(&raw) {
                            crypto.hmac_hex(b"frasm-cred-hex-v1", raw.as_bytes(), raw.len() / 2)
                        } else {
                            text.to_string()
                        }
                    })
                }
            };
            push_value_edit(
                edits,
                inventory,
                options,
                ConfidentialCategory::Credentials,
                *val_tok,
                val_span,
                replacement,
            );
            return Some(2);
        }
    }

    // Category 1 CIDRs in routing/LSP protocols (`bgp`, `rip`, `ldp`, `rpkirtr`, `babel`, `lspping`).
    if matches!(
        (protocol, keyword),
        (
            Protocol::Bgp | Protocol::Rip | Protocol::Ldp | Protocol::Rpkirtr | Protocol::Babel,
            "prefix" | "nlri"
        ) | (Protocol::Bgp, "withdraw")
            | (Protocol::Lspping, "fec")
    ) && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
        && let Some(raw_text) = decode_token_text(*val_tok, val_slice)
        && let Some(cidr_result) = try_anonymize_cidr(&raw_text, engine)
    {
        if let Some(mapped) = cidr_result {
            push_value_edit(
                edits,
                inventory,
                options,
                ConfidentialCategory::Ip,
                *val_tok,
                val_span,
                engine.map(|_| mapped),
            );
        }
        return Some(2);
    }

    // Category 1 AMS 6-octet NetIDs (`targetnetid`, `srcnetid`).
    if protocol == Protocol::Ams
        && matches!(keyword, "targetnetid" | "srcnetid")
        && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
        && let Some(raw_text) = decode_token_text(*val_tok, val_slice)
        && let Some(netid_result) = try_anonymize_ams_netid(&raw_text, engine)
    {
        if let Some(mapped) = netid_result {
            push_value_edit(
                edits,
                inventory,
                options,
                ConfidentialCategory::Ip,
                *val_tok,
                val_span,
                engine.map(|_| mapped),
            );
        }
        return Some(2);
    }

    // DNS/mDNS/LLMNR/NBNS/DoH `rdata` (IP -> Cat 1; domain/MX/TXT -> Cat 3).
    if matches!(
        protocol,
        Protocol::Dns | Protocol::Mdns | Protocol::Llmnr | Protocol::Nbns | Protocol::Doh
    ) && keyword == "rdata"
        && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
        && let Some(raw_text) = decode_token_text(*val_tok, val_slice)
    {
        if let Some((category, mapped_opt)) = transform_dns_rdata(&raw_text, options, engine) {
            push_value_edit(
                edits, inventory, options, category, *val_tok, val_span, mapped_opt,
            );
        }
        return Some(2);
    }

    // Category 1 / Category 3 IP-or-hostname fields (`addr`, `hosthdr`, `nodeid`).
    if matches!(
        (protocol, keyword),
        (
            Protocol::Lldp
                | Protocol::Cdp
                | Protocol::Socks
                | Protocol::Wsdiscovery
                | Protocol::Gtpc
                | Protocol::Sccp
                | Protocol::H323,
            "addr" | "rasaddr"
        ) | (
            Protocol::Http | Protocol::Doh | Protocol::Ocsp | Protocol::Ssdp | Protocol::Ntlm,
            "hosthdr"
        ) | (Protocol::Pfcp, "nodeid")
    ) && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
        && let Some(raw_text) = decode_token_text(*val_tok, val_slice)
    {
        if let Some(ip_result) = try_anonymize_ip_or_hostport(&raw_text, engine) {
            if let Some(mapped) = ip_result {
                push_value_edit(
                    edits,
                    inventory,
                    options,
                    ConfidentialCategory::Ip,
                    *val_tok,
                    val_span,
                    engine.map(|_| mapped),
                );
            }
            return Some(2);
        }
        if matches!(keyword, "hosthdr" | "nodeid") {
            let mapped = engine.map(|crypto| crypto.pseudonymize_domain(&raw_text));
            push_value_edit(
                edits,
                inventory,
                options,
                ConfidentialCategory::NamesAndIds,
                *val_tok,
                val_span,
                mapped,
            );
            return Some(2);
        }
        let mapped = engine
            .map(|crypto| crypto.pseudonymize_identifier(b"frasm-addr-v1", "node", &raw_text));
        push_value_edit(
            edits,
            inventory,
            options,
            ConfidentialCategory::NamesAndIds,
            *val_tok,
            val_span,
            mapped,
        );
        return Some(2);
    }

    // Category 1 / Category 3 SIP headers & URIs.
    if protocol == Protocol::Sip
        && matches!(
            keyword,
            "uri" | "from" | "to" | "via" | "contact" | "callid"
        )
        && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
        && let Some(raw_text) = decode_token_text(*val_tok, val_slice)
    {
        let (ip_hit, name_hit, rebuilt) = transform_sip_value(&raw_text, options, engine);
        if ip_hit {
            inventory.record(ConfidentialCategory::Ip);
        }
        if name_hit {
            inventory.record(ConfidentialCategory::NamesAndIds);
        }
        if ((ip_hit && options.obfuscate_ips) || (name_hit && options.obfuscate_names_and_ids))
            && engine.is_some()
        {
            edits.push(TextEdit {
                start: val_span.start,
                end: val_span.end,
                replacement: format_replacement_token(*val_tok, &rebuilt),
            });
        }
        return Some(2);
    }

    // Category 1 / Category 3 URI / URL fields.
    if matches!(
        (protocol, keyword),
        (
            Protocol::Http
                | Protocol::Doh
                | Protocol::Ocsp
                | Protocol::Ntlm
                | Protocol::Icap
                | Protocol::Rtsp,
            "uri"
        ) | (Protocol::Coap, "uripath")
            | (Protocol::Opcua, "endpointurl")
            | (Protocol::Slp, "url")
            | (Protocol::Ssdp, "location")
            | (Protocol::Wsdiscovery, "xaddrs")
    ) && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
        && let Some(raw_text) = decode_token_text(*val_tok, val_slice)
    {
        let (ip_hit, name_hit, rebuilt) = transform_uri_or_url(&raw_text, options, engine);
        if ip_hit {
            inventory.record(ConfidentialCategory::Ip);
        }
        if name_hit {
            inventory.record(ConfidentialCategory::NamesAndIds);
        }
        if ((ip_hit && options.obfuscate_ips) || (name_hit && options.obfuscate_names_and_ids))
            && engine.is_some()
        {
            edits.push(TextEdit {
                start: val_span.start,
                end: val_span.end,
                replacement: format_replacement_token(*val_tok, &rebuilt),
            });
        }
        return Some(2);
    }

    // Category 3 `doip vin` (17-char uppercase alphanumeric) and `gtpc imsi` (15-digit numeric).
    if protocol == Protocol::Doip
        && keyword == "vin"
        && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
    {
        let replacement = engine.and_then(|crypto| {
            decode_token_text(*val_tok, val_slice).map(|raw| crypto.pseudonymize_vin(&raw))
        });
        push_value_edit(
            edits,
            inventory,
            options,
            ConfidentialCategory::NamesAndIds,
            *val_tok,
            val_span,
            replacement,
        );
        return Some(2);
    }

    if protocol == Protocol::Gtpc
        && keyword == "imsi"
        && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
    {
        let replacement = engine.and_then(|crypto| {
            decode_token_text(*val_tok, val_slice).map(|raw| crypto.pseudonymize_imsi(&raw))
        });
        push_value_edit(
            edits,
            inventory,
            options,
            ConfidentialCategory::NamesAndIds,
            *val_tok,
            val_span,
            replacement,
        );
        return Some(2);
    }

    // Category 3 domain-style fields.
    if is_domain_modifier(protocol, keyword)
        && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
    {
        let replacement = engine.and_then(|crypto| {
            decode_token_text(*val_tok, val_slice).map(|raw| crypto.pseudonymize_domain(&raw))
        });
        push_value_edit(
            edits,
            inventory,
            options,
            ConfidentialCategory::NamesAndIds,
            *val_tok,
            val_span,
            replacement,
        );
        return Some(2);
    }

    // Category 3 generic L7 identifier/name/path/topic/RAN fields.
    if let Some((domain_tag, prefix)) = generic_identity_modifier(protocol, keyword)
        && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
    {
        let replacement = engine.and_then(|crypto| {
            decode_token_text(*val_tok, val_slice).map(|raw| {
                if matches!(
                    (protocol, keyword),
                    (Protocol::Ngap | Protocol::S1ap, "naspdu")
                ) && is_even_hex(&raw)
                {
                    crypto.hmac_hex(domain_tag, raw.as_bytes(), (raw.len() / 2).max(1))
                } else if matches!(
                    (protocol, keyword),
                    (Protocol::Ngap | Protocol::S1ap, "plmn")
                ) {
                    String::from("00101")
                } else if keyword == "path" && raw.starts_with('/') {
                    pseudonymize_path_and_query(&raw, Some(crypto)).1
                } else {
                    crypto.pseudonymize_identifier(domain_tag, prefix, &raw)
                }
            })
        });
        push_value_edit(
            edits,
            inventory,
            options,
            ConfidentialCategory::NamesAndIds,
            *val_tok,
            val_span,
            replacement,
        );
        return Some(2);
    }

    None
}

/// Returns `true` when `(protocol, keyword)` represents a domain name or FQDN modifier.
fn is_domain_modifier(protocol: Protocol, keyword: &str) -> bool {
    matches!(
        (protocol, keyword),
        (
            Protocol::Dns | Protocol::Mdns | Protocol::Llmnr | Protocol::Nbns | Protocol::Doh,
            "qname"
        ) | (Protocol::Nbns, "scope")
            | (Protocol::Tls | Protocol::Dtls | Protocol::Quic, "sni")
            | (Protocol::Whois, "domain")
            | (
                Protocol::Dhcp
                    | Protocol::Syslog
                    | Protocol::Radius
                    | Protocol::Zabbix
                    | Protocol::Collectd,
                "hostname"
            )
            | (
                Protocol::Diameter,
                "originhost" | "realm" | "dsthost" | "dstrealm"
            )
            | (Protocol::Gtpc, "apn")
            | (Protocol::Rtcp, "cname")
    )
}

/// Returns `(hmac_domain, prefix)` for Category 3 generic L7 identifier, path, topic, and RAN modifiers.
fn generic_identity_modifier(
    protocol: Protocol,
    keyword: &str,
) -> Option<(&'static [u8], &'static str)> {
    match (protocol, keyword) {
        (Protocol::Nbss, "calledname" | "callingname")
        | (Protocol::Nbdgm, "srcname" | "dstname") => Some((b"frasm-nb-v1", "nb")),
        (Protocol::Grpc, "service" | "method") => Some((b"frasm-grpc-v1", "grpc")),
        (Protocol::Icap, "service") => Some((b"frasm-icap-v1", "svc")),
        (Protocol::Rtsp, "session") => Some((b"frasm-rtsp-v1", "sess")),
        (Protocol::Opcua, "nodeid") => Some((b"frasm-opcua-v1", "node")),
        (Protocol::Wsdiscovery, "scopes") | (Protocol::Slp, "scopelist") => {
            Some((b"frasm-scope-v1", "scope"))
        }
        (Protocol::Ssdp, "usn") => Some((b"frasm-ssdp-v1", "usn")),
        (Protocol::Radius, "callingid" | "calledid") => Some((b"frasm-radius-id-v1", "cid")),
        (Protocol::Diameter, "sessionid") => Some((b"frasm-diam-sess-v1", "sess")),
        (Protocol::Bmp, "sysname" | "sysdesc") => Some((b"frasm-bmp-v1", "bmp")),
        (Protocol::Capwap, "wtpname") => Some((b"frasm-capwap-v1", "wtp")),
        (Protocol::Sccp, "devicename" | "line") => Some((b"frasm-sccp-v1", "sccp")),
        (Protocol::Mgcp, "endpoint" | "callid") => Some((b"frasm-mgcp-v1", "mgcp")),
        (Protocol::Iscsi, "initiator" | "target") | (Protocol::Isns, "iscsiname") => {
            Some((b"frasm-iscsi-v1", "iqn"))
        }
        (Protocol::Drda, "srvnam" | "rdbnam") | (Protocol::Tns, "service" | "sid") => {
            Some((b"frasm-db-id-v1", "db"))
        }
        (Protocol::Smb, "share" | "filename") | (Protocol::Tftp, "filename") => {
            Some((b"frasm-file-v1", "res"))
        }
        (Protocol::Nfs, "path") => Some((b"frasm-nfs-v1", "path")),
        (Protocol::Vnc, "desktop") => Some((b"frasm-vnc-v1", "desk")),
        (Protocol::H323, "callingparty" | "calledparty") => Some((b"frasm-h323-v1", "party")),
        (Protocol::Smpp, "systemid" | "srcaddr" | "dstaddr") => Some((b"frasm-smpp-v1", "smpp")),
        (Protocol::C1222, "callingap" | "calledap" | "callingid" | "calledid") => {
            Some((b"frasm-c1222-v1", "ap"))
        }
        (Protocol::Ngap, "ranname" | "plmn" | "naspdu")
        | (Protocol::S1ap, "enbname" | "plmn" | "naspdu")
        | (Protocol::F1ap, "gnbduname")
        | (Protocol::E1ap, "gnbcuupname") => Some((b"frasm-ran-v1", "ran")),
        (Protocol::Mqtt | Protocol::Kafka, "clientid" | "topic") => {
            Some((b"frasm-pubsub-v1", "id"))
        }
        _ => None,
    }
}

/// Applies non-overlapping byte-span replacements to `source` in a single left-to-right pass.
fn apply_text_edits(source: &str, edits: &mut [TextEdit]) -> String {
    if edits.is_empty() {
        return source.to_string();
    }
    edits.sort_by_key(|edit| (edit.start, edit.end));
    let mut output = String::with_capacity(source.len());
    let mut cursor = 0usize;
    for edit in edits.iter() {
        if edit.start < cursor || edit.end > source.len() || edit.start > edit.end {
            continue;
        }
        output.push_str(&source[cursor..edit.start]);
        output.push_str(&edit.replacement);
        cursor = edit.end;
    }
    output.push_str(&source[cursor..]);
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::compile_program;
    use crate::parser::{parse_program, validate_semantics};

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

        // Reserved IPv4 addresses remain unchanged.
        for preserved in [
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(255, 255, 255, 255),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(224, 0, 0, 251),
            Ipv4Addr::new(239, 255, 255, 250),
        ] {
            assert_eq!(engine.anonymize_ipv4(preserved), preserved);
        }

        // Clamping moves disallowed first octets into valid unicast space.
        let mut zero_net = [0, 5, 6, 7];
        clamp_ipv4_unicast(&mut zero_net);
        assert!(zero_net[0] != 0 && zero_net[0] != 127 && zero_net[0] < 224);
        let mut loopback_net = [127, 5, 6, 7];
        clamp_ipv4_unicast(&mut loopback_net);
        assert!(loopback_net[0] != 0 && loopback_net[0] != 127 && loopback_net[0] < 224);
        let mut high_net = [240, 5, 6, 7];
        clamp_ipv4_unicast(&mut high_net);
        assert!(high_net[0] != 0 && high_net[0] != 127 && high_net[0] < 224);

        let v6_a = engine.anonymize_ipv6("2001:db8:abcd:1234::1".parse().unwrap());
        let v6_b = engine.anonymize_ipv6("2001:db8:abcd:1234::cafe".parse().unwrap());
        assert_eq!(&v6_a.octets()[..8], &v6_b.octets()[..8]);
        assert_ne!(&v6_a.octets()[8..], &v6_b.octets()[8..]);
        assert_ne!(v6_a.octets()[0], 0xff);
        assert!(!(v6_a.octets()[0] == 0x00 && v6_a.octets()[1] == 0x00));

        // Reserved IPv6 addresses remain unchanged.
        for preserved in [
            Ipv6Addr::UNSPECIFIED,
            Ipv6Addr::LOCALHOST,
            "ff02::1".parse::<Ipv6Addr>().unwrap(),
        ] {
            assert_eq!(engine.anonymize_ipv6(preserved), preserved);
        }

        let mut v6_zero = [0x00, 0x00, 0x11, 0x22, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        clamp_ipv6_unicast(&mut v6_zero);
        assert!(!(v6_zero[0] == 0x00 && v6_zero[1] == 0x00) && v6_zero[0] != 0xff);
        let mut v6_mcast = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        clamp_ipv6_unicast(&mut v6_mcast);
        assert!(v6_mcast[0] != 0xff);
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
}
