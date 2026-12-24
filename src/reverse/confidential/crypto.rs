//! Cryptographic pseudonymization primitives (AES-128 Crypto-PAn, HMAC-SHA256, CIDR/MAC/AMS helpers).

use aes::Aes128;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit as _};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::reverse::{bytes_to_hex_lower, format_mac_lower};

/// HMAC-SHA256 type alias backed by the workspace's existing `hmac` and `sha2` crates.
type HmacSha256 = Hmac<Sha256>;

/// RFC 1035 maximum total wire length for a domain name without trailing dot.
pub(super) const MAX_DNS_DOMAIN_BYTES: usize = 253;

/// ISO 3779-safe uppercase alphanumeric alphabet (excludes `I`, `O`, and `Q`) for redacted VINs.
const VIN_ALPHABET: &[u8] = b"0123456789ABCDEFGHJKLMNPRSTUVWXYZ";

/// Cryptographic state encapsulating the Crypto-PAn AES-128 cipher, pad block, and HMAC-SHA256 key.
pub(super) struct CryptoEngine {
    /// AES-128 block cipher initialized with `key[0..16]`.
    aes_cipher: Aes128,
    /// Secret 128-bit padding block produced by encrypting `key[16..32]` with `aes_cipher`.
    pad_block: [u8; 16],
    /// Full 256-bit secret key used for domain-separated HMAC-SHA256 pseudonyms.
    hmac_key: [u8; 32],
}

impl CryptoEngine {
    /// Initializes a Crypto-PAn AES-128 engine and HMAC-SHA256 key from a 32-byte secret key.
    pub(super) fn new(key: [u8; 32]) -> Self {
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
    pub(super) fn hmac_bytes(&self, domain: &[u8], value: &[u8]) -> [u8; 32] {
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
    pub(super) fn hmac_hex(&self, domain: &[u8], value: &[u8], byte_len: usize) -> String {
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
    pub(super) fn anonymize_ipv4(&self, address: Ipv4Addr) -> Ipv4Addr {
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
    pub(super) fn anonymize_ipv6(&self, address: Ipv6Addr) -> Ipv6Addr {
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
    pub(super) fn anonymize_ip(&self, address: IpAddr) -> IpAddr {
        match address {
            IpAddr::V4(ipv4) => IpAddr::V4(self.anonymize_ipv4(ipv4)),
            IpAddr::V6(ipv6) => IpAddr::V6(self.anonymize_ipv6(ipv6)),
        }
    }

    /// Maps a unicast MAC address to a locally administered unicast MAC via HMAC-SHA256.
    pub(super) fn anonymize_unicast_mac(&self, mac: [u8; 6]) -> [u8; 6] {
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
    pub(super) fn pseudonymize_domain(&self, domain: &str) -> String {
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
    pub(super) fn pseudonymize_l2_value(&self, value: &str, max_bytes: usize) -> String {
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
    pub(super) fn pseudonymize_vin(&self, vin: &str) -> String {
        let digest = self.hmac_bytes(b"frasm-vin-v1", vin.as_bytes());
        let mut result = String::with_capacity(17);
        for &byte_value in digest.iter().take(17) {
            let alphabet_index = usize::from(byte_value) % VIN_ALPHABET.len();
            result.push(char::from(VIN_ALPHABET[alphabet_index]));
        }
        result
    }

    /// Produces a deterministic 15-digit numeric International Mobile Subscriber Identity (IMSI).
    pub(super) fn pseudonymize_imsi(&self, imsi: &str) -> String {
        let digest = self.hmac_bytes(b"frasm-imsi-v1", imsi.as_bytes());
        let mut result = String::with_capacity(15);
        for &byte_value in &digest[..15] {
            let digit = char::from(b'0' + (byte_value % 10));
            result.push(digit);
        }
        result
    }

    /// Pseudonymizes an individual URI path segment as `seg-<6hex>`.
    pub(super) fn pseudonymize_path_segment(&self, segment: &str) -> String {
        let digest = self.hmac_bytes(b"frasm-seg-v1", segment.as_bytes());
        format!("seg-{}", bytes_to_hex_lower(&digest[..3]))
    }

    /// Pseudonymizes a generic L7 identifier (call IDs, device names, topics, shares, filenames).
    pub(super) fn pseudonymize_identifier(
        &self,
        domain_tag: &[u8],
        prefix: &str,
        value: &str,
    ) -> String {
        let digest = self.hmac_bytes(domain_tag, value.as_bytes());
        format!("{prefix}-{}", bytes_to_hex_lower(&digest[..4]))
    }

    /// Derives a deterministic non-zero `u16` pseudonym for numeric auth keys (e.g., `rrcp`/`rldp authkey`).
    pub(super) fn anonymize_u16(&self, domain: &[u8], raw: &str) -> u16 {
        let digest = self.hmac_bytes(domain, raw.as_bytes());
        u16::from_be_bytes([digest[0], digest[1]])
    }

    /// Derives a deterministic `u32` pseudonym for numeric secret words (e.g., `ts2 privkey`, `foe password`).
    pub(super) fn anonymize_u32(&self, domain: &[u8], raw: &str) -> u32 {
        let digest = self.hmac_bytes(domain, raw.as_bytes());
        u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
    }
}

/// Returns `true` when an IPv4 address must remain verbatim (`0.0.0.0`, `255.255.255.255`, `127.0.0.0/8`, `224.0.0.0/4`).
pub(super) fn is_preserved_ipv4(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    address.is_unspecified()
        || address.is_broadcast()
        || address.is_loopback()
        || (224..=239).contains(&octets[0])
}

/// Returns `true` when an IPv6 address must remain verbatim (`::`, `::1`, `ff00::/8`).
pub(super) fn is_preserved_ipv6(address: Ipv6Addr) -> bool {
    address.is_unspecified() || address.is_loopback() || address.octets()[0] == 0xff
}

/// Returns `true` when an IP address belongs to a preserved special-purpose range.
pub(super) fn is_preserved_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ipv4) => is_preserved_ipv4(ipv4),
        IpAddr::V6(ipv6) => is_preserved_ipv6(ipv6),
    }
}

/// Clamps anonymized unicast IPv4 outputs out of `0.0.0.0/8`, `127.0.0.0/8`, and `224.0.0.0/3`.
///
/// Adjusting only the top 4 MSBs of octet 0 guarantees `/8..=/32` subnet prefixes remain preserved.
pub(super) fn clamp_ipv4_unicast(octets: &mut [u8; 4]) {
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
pub(super) fn clamp_ipv6_unicast(octets: &mut [u8; 16]) {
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
pub(super) fn parse_mac_bytes(raw: &str) -> Option<[u8; 6]> {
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
pub(super) fn is_preserved_mac(mac: [u8; 6]) -> bool {
    mac == [0; 6] || mac == [0xff; 6] || (mac[0] & 0x01) == 0x01
}

/// Returns `true` when `text` is a non-empty even-length ASCII hexadecimal string.
pub(super) fn is_even_hex(text: &str) -> bool {
    !text.is_empty()
        && text.len().is_multiple_of(2)
        && text.bytes().all(|byte_val| byte_val.is_ascii_hexdigit())
}

/// Attempts to parse and anonymize a `<ip>/<prefix_len>` CIDR string.
pub(super) fn try_anonymize_cidr(
    text: &str,
    engine: Option<&CryptoEngine>,
) -> Option<Option<String>> {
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
pub(super) fn try_anonymize_ip_or_hostport(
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
pub(super) fn try_anonymize_ams_netid(
    text: &str,
    engine: Option<&CryptoEngine>,
) -> Option<Option<String>> {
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
