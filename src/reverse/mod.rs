//! Native PCAP and PCAPNG to `.frasm` reverse decompiler for FrameAssembly.
//!
//! This module implements the five-stage decompilation pipeline that translates binary `.pcap` and
//! `.pcapng` packet captures back into canonical, lowercase `.frasm` network traffic specifications:
//!
//! 1. **Container Normalization (`container`)**: Streams legacy PCAP (microsecond and nanosecond
//!    magic numbers) and PCAPNG (`SectionHeaderBlock`, `InterfaceDescriptionBlock`,
//!    `EnhancedPacketBlock`, `SimplePacketBlock`, `PacketBlock`), scales `IfTsResol` timestamps to
//!    nanoseconds, normalizes link-layer types (`ETHERNET`, `RAW`, `IPV4`, `IPV6`, `LINUX_SLL`,
//!    `LINUX_SLL2`, `NULL`, `LOOP`) into Ethernet II frames, and strips 60/64-byte Ethernet zero
//!    padding and 4-byte FCS trailers.
//! 2. **Layer 2–7 Modular Protocol Dissection (`l2`, `l3`, `l4`, `l7`)**: Decodes all 1,175 native
//!    protocols across Layer 2 through Layer 7 into strongly-typed modifier structures and
//!    canonical `.frasm` token strings.
//! 3. **Deterministic Topology Discovery (`topology`)**: Infers sequential `host1`, `host2`, ...
//!    declarations, tracks dominant unicast MAC addresses, pairs broadcast/multicast traffic, and
//!    locks directional arrows (`->` vs `<-`) per endpoint pair.
//! 4. **Per-Packet Self-Check Oracle (`oracle`)**: Compiles each candidate `.frasm` statement in
//!    isolation via FrameAssembly's own forward compiler and preserves clean, readable high-level
//!    `.frasm` statements (or steps down to raw L4/L2 if a candidate statement fails to compile).
//! 5. **Shadow-State Elision & Emission (`shadow_emit`)**: Mirrors the forward compiler's 4-tuple
//!    TCP sequence/acknowledgment state machine and bidirectional port inheritance to elide
//!    redundant defaults and emit canonical `host` and `capture` blocks.

pub(crate) mod carriers;
pub mod confidential;
pub(crate) mod container;
pub(crate) mod l2;
pub(crate) mod l3;
pub(crate) mod l4;
pub(crate) mod l7;
pub(crate) mod linktypes;
pub(crate) mod oracle;
pub(crate) mod shadow_emit;
pub(crate) mod topology;

pub use self::shadow_emit::{
    stream_reverse_capture_file, stream_reverse_capture_file_confidential,
};

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::IpAddr;

use crate::ast::{L2Modifiers, L3Modifiers, L4Modifiers, Protocol, TransportProto};
use crate::error::CompilerError;

/// Summary statistics and `.frasm` source code returned by the decompiler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReverseOutput {
    /// Generated canonical lowercase `.frasm` code.
    pub frasm: String,
    /// Total number of packets reversed.
    pub packet_count: usize,
    /// Total number of `hostN` definitions emitted.
    pub host_count: usize,
    /// Non-fatal container warnings (e.g., skipped non-Ethernet interfaces or salvaged truncated EOF).
    pub warnings: Vec<String>,
}

/// Normalized frame and nanosecond timestamp extracted for `frameassembly show`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShowCapturePacket {
    /// Capture timestamp in nanoseconds since the Unix epoch.
    pub timestamp_ns: u64,
    /// Normalized Ethernet II frame bytes (or `LINUX_SLL2` bytes when `linktype == 276`).
    pub raw_eth_frame: Vec<u8>,
    /// Standard libpcap/PCAPNG link-layer header type (`LINKTYPE_ETHERNET = 1` or `LINKTYPE_LINUX_SLL2 = 276`).
    pub linktype: u32,
}

/// Result returned by a protocol dissector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolDissection {
    /// Identified FrameAssembly [`Protocol`].
    pub protocol: Protocol,
    /// Canonical lowercase `.frasm` protocol keyword and protocol-specific modifiers
    /// (e.g., `"dns query txid 0x1a2b qname \"example.com\" qtype \"a\""`).
    /// Does NOT include caller/callee arrows, L2/L3/L4 universal modifiers, `payload`/`hexpayload`, or `wait`.
    pub tokens: String,
    /// Residual application payload bytes to attach as `payload "..."` or `hexpayload "..."`.
    pub residual_payload: Vec<u8>,
    /// Optional explicit `transport tcp` or `transport udp` modifier if non-default for this protocol.
    pub explicit_transport: Option<TransportProto>,
}

/// Normalized, dissected packet representation across L2–L7.
#[derive(Debug, Clone)]
pub(crate) struct DissectedPacket {
    /// Capture timestamp in nanoseconds.
    pub timestamp_ns: u64,
    /// Normalized Ethernet II frame bytes (or raw 20B `LINUX_SLL2` + MCTP payload when `linktype == 276`).
    pub raw_eth_frame: Vec<u8>,
    /// Normalized link-layer header type (`LINKTYPE_ETHERNET = 1` or `LINKTYPE_LINUX_SLL2 = 276`).
    pub linktype: u32,
    /// Whether the original capture linktype was L3-only (`RAW`/`IPV4`/`IPV6`/`NULL`/`LOOP`).
    pub is_l3_only: bool,
    /// Whether the original capture linktype carried a real destination MAC (`true` only on `ETHERNET`).
    pub has_dst_mac: bool,
    /// Outer source MAC address.
    pub src_mac: [u8; 6],
    /// Outer destination MAC address.
    pub dst_mac: [u8; 6],
    /// Parsed L2 modifiers (`vlan`, `qinq`, `mpls`, `ethertype`, `src_mac`, `dst_mac`).
    pub l2: L2Modifiers,
    /// Inner EtherType (or IEEE 802.3 length <= 1500) following any VLAN/QinQ/MPLS tags.
    pub inner_ethertype: u16,
    /// Source IP address if an IPv4/IPv6 header (or ARP) is present.
    pub src_ip: Option<IpAddr>,
    /// Destination IP address if an IPv4/IPv6 header (or ARP) is present.
    pub dst_ip: Option<IpAddr>,
    /// Whether `src_ip`/`dst_ip` came from an actual IPv4/IPv6 L3 header (`true`) vs pure L2/ARP (`false`).
    pub has_ip_header: bool,
    /// IP protocol / Next Header number if `has_ip_header` is `true`.
    pub ip_proto: Option<u8>,
    /// Parsed L3 modifiers (`ttl`, `dscp`, `ecn`, `flowlabel`, `ipid`, `df`, `mf`, `frag_offset`).
    pub l3: L3Modifiers,
    /// Parsed L4 modifiers (`src_port`, `dst_port`, `transport`, `tcp_flags`, `urgent`, `tcp_options`, `sctp_params`).
    pub l4: L4Modifiers,
    /// TCP sequence number if TCP.
    pub seq: Option<u32>,
    /// TCP acknowledgment number if TCP.
    pub ack_num: Option<u32>,
    /// TCP window size if TCP.
    pub win: Option<u16>,
    /// Raw L4 payload bytes (after TCP/UDP/SCTP header), or L3 payload bytes, or L2 payload bytes.
    pub l4_payload: Vec<u8>,
    /// Raw L2 payload bytes (immediately after Ethernet/VLAN/QinQ/MPLS header).
    pub l2_payload: Vec<u8>,
    /// High-level protocol dissection result.
    pub dissection: ProtocolDissection,
    /// Whether this packet carried an OS NIC TX `CHECKSUM_PARTIAL` offload pseudo-header seed.
    pub(crate) tx_offload_checksum: bool,
}

/// Runs Stages 2–5 over normalized container frames and merges container + shadow-emitter warnings.
fn reverse_from_capture_result(capture_result: container::CaptureReadResult) -> ReverseOutput {
    let mut comments: Vec<Option<String>> = Vec::with_capacity(capture_result.frames.len());
    let mut tx_offload_count = 0usize;
    let packets: Vec<DissectedPacket> = capture_result
        .frames
        .into_iter()
        .map(|mut frame| {
            comments.push(frame.comment.take());
            let pkt = l2::dissect_packet(frame);
            if pkt.tx_offload_checksum {
                tx_offload_count += 1;
            }
            pkt
        })
        .collect();
    let topology = topology::build_topology(&packets);
    let mut output = shadow_emit::emit_frasm_program(&packets, &topology, &comments);
    let mut combined_warnings = capture_result.warnings;
    if tx_offload_count > 0 {
        combined_warnings.push(alloc::format!(
            "Detected OS NIC TX CHECKSUM_PARTIAL offload checksum seed on {} frame(s); normalized without emitting badchecksum",
            tx_offload_count
        ));
    }
    if !combined_warnings.is_empty() {
        combined_warnings.extend(output.warnings);
        output.warnings = combined_warnings;
    }
    output
}

/// Decompiles a binary `.pcap` or `.pcapng` capture stream into canonical `.frasm` code.
///
/// # Errors
/// Returns [`CompilerError::BackendError`] if the stream is not a valid `.pcap` or `.pcapng`
/// capture or if an I/O or container framing error occurs.
pub fn reverse_pcap_reader<R: std::io::Read>(reader: R) -> Result<ReverseOutput, CompilerError> {
    let capture_result = container::read_capture_frames_with_warnings(reader)
        .map_err(CompilerError::BackendError)?;
    Ok(reverse_from_capture_result(capture_result))
}

/// Reads an in-memory `.pcap` or `.pcapng` byte slice zero-copy into normalized Ethernet II frames
/// and non-fatal container warnings for `frameassembly show`.
///
/// # Errors
/// Returns an error string if `bytes` is not a valid `.pcap` or `.pcapng` capture.
pub fn read_capture_bytes_for_show(
    bytes: &[u8],
) -> Result<(Vec<ShowCapturePacket>, Vec<String>), String> {
    let capture_result = container::read_capture_slice_with_warnings(bytes)?;
    let packets = capture_result
        .frames
        .into_iter()
        .map(|frame| ShowCapturePacket {
            timestamp_ns: frame.timestamp_ns,
            raw_eth_frame: frame.eth_bytes,
            linktype: frame.linktype,
        })
        .collect();
    Ok((packets, capture_result.warnings))
}

/// Reads a `.pcap` or `.pcapng` file on disk into normalized Ethernet II frames and non-fatal
/// container warnings for `frameassembly show`.
///
/// # Errors
/// Returns an error string if `path` cannot be opened or is not a valid `.pcap` or `.pcapng` capture.
pub fn read_capture_for_show(path: &str) -> Result<(Vec<ShowCapturePacket>, Vec<String>), String> {
    let file = std::fs::File::open(path)
        .map_err(|error| alloc::format!("Failed to open capture file '{path}': {error}"))?;
    let capture_result =
        container::read_capture_frames_with_warnings(std::io::BufReader::new(file))?;
    let packets = capture_result
        .frames
        .into_iter()
        .map(|frame| ShowCapturePacket {
            timestamp_ns: frame.timestamp_ns,
            raw_eth_frame: frame.eth_bytes,
            linktype: frame.linktype,
        })
        .collect();
    Ok((packets, capture_result.warnings))
}

/// Decompiles an in-memory `.pcap` or `.pcapng` byte slice zero-copy into canonical `.frasm` code.
///
/// # Errors
/// Returns [`CompilerError::BackendError`] if `bytes` is not a valid `.pcap` or `.pcapng` capture.
pub fn reverse_pcap_bytes(bytes: &[u8]) -> Result<ReverseOutput, CompilerError> {
    let capture_result =
        container::read_capture_slice_with_warnings(bytes).map_err(CompilerError::BackendError)?;
    Ok(reverse_from_capture_result(capture_result))
}

/// Decompiles a `.pcap` or `.pcapng` file on disk into canonical `.frasm` code.
///
/// # Errors
/// Returns [`CompilerError::BackendError`] if the file cannot be opened or is not a valid capture.
pub fn reverse_pcap_file(
    path: impl AsRef<std::path::Path>,
) -> Result<ReverseOutput, CompilerError> {
    let path_ref = path.as_ref();
    let file = std::fs::File::open(path_ref).map_err(|error| {
        CompilerError::BackendError(alloc::format!(
            "Failed to open capture file '{}': {}",
            path_ref.display(),
            error
        ))
    })?;
    let reader = std::io::BufReader::new(file);
    reverse_pcap_reader(reader)
}

/// Formats a 6-byte MAC address as lowercase colon-separated hexadecimal (`aa:bb:cc:dd:ee:ff`).
pub(crate) fn format_mac_lower(mac: [u8; 6]) -> String {
    alloc::format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5]
    )
}

/// Escapes a UTF-8 string for inclusion inside a `.frasm` double-quoted string literal.
pub(crate) fn escape_frasm_string(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\r' => escaped.push_str("\\r"),
            '\n' => escaped.push_str("\\n"),
            '\t' => escaped.push_str("\\t"),
            control if (control as u32) < 0x20 || (control as u32) == 0x7f => {
                let _ = write!(escaped, "\\x{:02x}", control as u32);
            }
            ordinary => escaped.push(ordinary),
        }
    }
    escaped
}

/// Encodes a byte slice as a lowercase contiguous hexadecimal string.
pub(crate) fn bytes_to_hex_lower(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for &byte_val in bytes {
        let _ = write!(hex, "{:02x}", byte_val);
    }
    hex
}

/// Formats residual payload bytes as `payload "..."` when printable ASCII/UTF-8 or `hexpayload "..."` otherwise.
///
/// Returns an empty string when `bytes` is empty.
pub(crate) fn format_payload_modifier(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if bytes.iter().all(|&byte_val| {
        (0x20..=0x7e).contains(&byte_val) || matches!(byte_val, b'\r' | b'\n' | b'\t')
    }) && let Ok(text) = core::str::from_utf8(bytes)
    {
        return alloc::format!("payload \"{}\"", escape_frasm_string(text));
    }
    alloc::format!("hexpayload \"{}\"", bytes_to_hex_lower(bytes))
}

/// Reads a big-endian `u16` from `bytes` at `offset`.
pub(crate) fn be_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

/// Reads a big-endian `u32` from `bytes` at `offset`.
pub(crate) fn be_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

/// Reads a big-endian `u64` from `bytes` at `offset`.
pub(crate) fn be_u64(bytes: &[u8], offset: usize) -> u64 {
    let mut buffer = [0u8; 8];
    buffer.copy_from_slice(&bytes[offset..offset + 8]);
    u64::from_be_bytes(buffer)
}

/// Reads a little-endian `u32` from `bytes` at `offset`.
pub(crate) fn le_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

/// Reads a 6-byte MAC address from `bytes` at `offset`.
pub(crate) fn mac_at(bytes: &[u8], offset: usize) -> [u8; 6] {
    [
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
    ]
}

/// Reads an `Ipv4Addr` from `bytes` at `offset`.
pub(crate) fn ipv4_at(bytes: &[u8], offset: usize) -> core::net::Ipv4Addr {
    core::net::Ipv4Addr::new(
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    )
}

/// Reads an `Ipv6Addr` from `bytes` at `offset`.
pub(crate) fn ipv6_at(bytes: &[u8], offset: usize) -> core::net::Ipv6Addr {
    let mut buffer = [0u8; 16];
    buffer.copy_from_slice(&bytes[offset..offset + 16]);
    core::net::Ipv6Addr::from(buffer)
}

/// Appends ` <keyword> <value>` onto `output` when `value != default`.
pub(crate) fn push_if<T: PartialEq + core::fmt::Display>(
    output: &mut String,
    keyword: &str,
    value: T,
    default: T,
) {
    if value != default {
        let _ = write!(output, " {keyword} {value}");
    }
}

/// Appends ` <keyword> 0x<value>` with `width` hex digits onto `output` when `value != default`.
pub(crate) fn push_hex(output: &mut String, keyword: &str, value: u64, default: u64, width: usize) {
    if value != default {
        let _ = write!(output, " {keyword} 0x{value:0width$x}");
    }
}

/// Returns `true` if `"<text>"` tokenizes cleanly as a single `Token::StringLit` whose raw body
/// passes FrameAssembly's Wave 1 escape validation (`parse_raw_string_lit` / `unescape_bytes`).
pub(crate) fn is_valid_raw_string_body(text: &str) -> bool {
    let mut chars = text.chars();
    while let Some(character) = chars.next() {
        if (character as u32) < 0x20 || (character as u32) == 0x7f || character == '"' {
            return false;
        }
        if character == '\\' {
            match chars.next() {
                Some(escaped) if (escaped as u32) >= 0x20 && (escaped as u32) != 0x7f => {}
                _ => return false,
            }
        }
    }
    crate::parser::unescape_string(text).is_ok()
}

/// Appends ` <keyword> "<value>"` onto `output` when `value != default`.
#[allow(
    dead_code,
    reason = "shared string-modifier formatting helper for reverse protocol dissectors"
)]
pub(crate) fn push_str_if(output: &mut String, keyword: &str, value: &str, default: &str) {
    if value != default {
        if is_valid_raw_string_body(value) {
            let _ = write!(output, " {keyword} \"{value}\"");
        } else {
            let _ = write!(output, " {keyword} \"{}\"", escape_frasm_string(value));
        }
    }
}

/// Appends ` <keyword> <ip>` onto `output` when `ip != default`.
#[allow(
    dead_code,
    reason = "shared IP-modifier formatting helper for reverse protocol dissectors"
)]
pub(crate) fn push_ip_if<T: PartialEq + core::fmt::Display>(
    output: &mut String,
    keyword: &str,
    ip: T,
    default: T,
) {
    if ip != default {
        let _ = write!(output, " {keyword} {ip}");
    }
}

/// Appends ` <keyword> <mac>` onto `output` when `mac != default`.
pub(crate) fn push_mac_if(output: &mut String, keyword: &str, mac: [u8; 6], default: [u8; 6]) {
    if mac != default {
        let _ = write!(output, " {keyword} {}", format_mac_lower(mac));
    }
}

/// Extracts `Ipv4Addr` from `src_ip` or returns `fallback`.
pub(crate) fn src_v4_or(
    src_ip: Option<IpAddr>,
    fallback: core::net::Ipv4Addr,
) -> core::net::Ipv4Addr {
    match src_ip {
        Some(IpAddr::V4(ipv4)) => ipv4,
        _ => fallback,
    }
}

/// Constructs a [`ProtocolDissection`] with no explicit L4 transport override.
pub(crate) fn sd(
    protocol: Protocol,
    tokens: String,
    residual_payload: Vec<u8>,
) -> ProtocolDissection {
    ProtocolDissection {
        protocol,
        tokens,
        residual_payload,
        explicit_transport: None,
    }
}

/// Constructs a [`ProtocolDissection`] with an explicit L4 transport override.
#[allow(
    dead_code,
    reason = "shared explicit-transport dissection constructor for reverse protocol dissectors"
)]
pub(crate) fn sd_tp(
    protocol: Protocol,
    tokens: String,
    residual_payload: Vec<u8>,
    explicit_transport: impl Into<Option<TransportProto>>,
) -> ProtocolDissection {
    ProtocolDissection {
        protocol,
        tokens,
        residual_payload,
        explicit_transport: explicit_transport.into(),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test assertions"
)]
mod tests {
    use super::*;
    use crate::backend::compile_program;
    use crate::parser::parse_program;
    use pcap_file::pcapng::PcapNgWriter;
    use pcap_file::pcapng::blocks::Block;
    use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
    use pcap_file::pcapng::blocks::interface_description::{
        InterfaceDescriptionBlock, InterfaceDescriptionOption, InterfaceTsResolution,
    };
    use std::borrow::Cow;
    use std::time::Duration;

    /// Serializes `(frame_bytes, timestamp_ns)` pairs into an in-memory PCAPNG buffer.
    fn frames_to_pcapng(frames: &[(Vec<u8>, u64)]) -> Vec<u8> {
        let mut buffer = Vec::new();
        let Ok(mut writer) = PcapNgWriter::new(&mut buffer) else {
            panic!("create PcapNgWriter");
        };
        let interface_block = InterfaceDescriptionBlock {
            linktype: pcap_file::DataLink::ETHERNET,
            snaplen: 65535,
            options: alloc::vec![InterfaceDescriptionOption::IfTsResol(
                InterfaceTsResolution::NANO
            )],
        };
        assert!(
            writer
                .write_block(&Block::InterfaceDescription(interface_block))
                .is_ok()
        );
        for (data, timestamp_ns) in frames {
            let packet_block = EnhancedPacketBlock {
                interface_id: 0,
                timestamp: Duration::from_nanos(*timestamp_ns),
                original_len: data.len() as u32,
                data: Cow::Borrowed(data),
                options: Vec::new(),
            };
            assert!(
                writer
                    .write_block(&Block::EnhancedPacket(packet_block))
                    .is_ok()
            );
        }
        buffer
    }

    /// MAC-only host pair used by the pure Layer 2 roundtrip fixtures.
    const MAC_HOSTS: &str = "host a { mac 02:00:00:00:00:01 }\nhost b { mac 02:00:00:00:00:02 }\n";

    /// IPv4 host pair (with explicit MACs) used by the IPv4 L2/L3/L4 roundtrip fixtures.
    const V4_HOSTS: &str = "host a { ip 10.0.0.1 mac 02:00:00:00:00:01 }\n\
                            host b { ip 10.0.0.2 mac 02:00:00:00:00:02 }\n";

    /// IPv6 host pair (with explicit MACs) used by the IPv6-only `ndp` and `mld` fixtures.
    const V6_HOSTS: &str = "host a { ip 2001:db8::1 mac 02:00:00:00:00:01 }\n\
                            host b { ip 2001:db8::2 mac 02:00:00:00:00:02 }\n";

    /// Inline L2/L3/L4 roundtrip fixtures as `(protocol, host_block, flow_body)` triples.
    ///
    /// Every one of the 31 L2 (8), L3 (20), and L4 (3) protocols appears exactly once. Each
    /// `flow_body` holds minimal v3.0.0 strict-lowercase statements for a `flow f(x, y)` whose
    /// second statement carries a `wait` so relative timestamps are exercised by the oracle.
    const L2_L3_L4_FIXTURES: [(&str, &str, &str); 31] = [
        ("arp", V4_HOSTS, "x -> y arp\n    y -> x arp wait 5ms"),
        (
            "vlan",
            MAC_HOSTS,
            "x -> y vlan 100\n    y -> x vlan 100 wait 5ms",
        ),
        (
            "qinq",
            MAC_HOSTS,
            "x -> y qinq 100 innervlan 200 payload \"QinQ-Body\"\n    y -> x qinq wait 5ms",
        ),
        ("lldp", MAC_HOSTS, "x -> y lldp\n    y -> x lldp wait 30s"),
        ("stp", MAC_HOSTS, "x -> y stp\n    x -> y stp wait 2s"),
        ("lacp", MAC_HOSTS, "x -> y lacp\n    y -> x lacp wait 1s"),
        (
            "eapol",
            MAC_HOSTS,
            "x -> y eapol\n    y -> x eapol wait 10ms",
        ),
        ("mpls", MAC_HOSTS, "x -> y mpls\n    y -> x mpls wait 1ms"),
        ("icmp", V4_HOSTS, "x -> y icmp\n    y -> x icmp wait 2ms"),
        ("ndp", V6_HOSTS, "x -> y ndp\n    y -> x ndp wait 2ms"),
        ("igmp", V4_HOSTS, "x -> y igmp\n    x -> y igmp wait 1s"),
        ("mld", V6_HOSTS, "x -> y mld\n    x -> y mld wait 1s"),
        ("gre", V4_HOSTS, "x -> y gre\n    y -> x gre wait 1ms"),
        ("vxlan", V4_HOSTS, "x -> y vxlan\n    y -> x vxlan wait 1ms"),
        (
            "geneve",
            V4_HOSTS,
            "x -> y geneve\n    y -> x geneve wait 1ms",
        ),
        ("ipsec", V4_HOSTS, "x -> y ipsec\n    y -> x ipsec wait 1ms"),
        ("esp", V4_HOSTS, "x -> y esp\n    y -> x esp wait 1ms"),
        ("ah", V4_HOSTS, "x -> y ah\n    y -> x ah wait 1ms"),
        (
            "ikev2",
            V4_HOSTS,
            "x -> y ikev2\n    y -> x ikev2 wait 20ms",
        ),
        (
            "wireguard",
            V4_HOSTS,
            "x -> y wireguard\n    y -> x wireguard wait 20ms",
        ),
        ("ospf", V4_HOSTS, "x -> y ospf\n    y -> x ospf wait 10s"),
        ("bgp", V4_HOSTS, "x -> y bgp\n    y -> x bgp wait 50ms"),
        ("rip", V4_HOSTS, "x -> y rip\n    y -> x rip wait 30s"),
        ("vrrp", V4_HOSTS, "x -> y vrrp\n    y -> x vrrp wait 1s"),
        ("hsrp", V4_HOSTS, "x -> y hsrp\n    y -> x hsrp wait 3s"),
        ("pim", V4_HOSTS, "x -> y pim\n    y -> x pim wait 30s"),
        ("bfd", V4_HOSTS, "x -> y bfd\n    y -> x bfd wait 300ms"),
        (
            "openflow",
            V4_HOSTS,
            "x -> y openflow\n    y -> x openflow wait 5ms",
        ),
        (
            "tcp",
            V4_HOSTS,
            "x -> y tcp dstport 443 syn mss 1460 sackperm\n    y -> x tcp syn ack wait 1ms\n    x -> y tcp ack wait 1ms",
        ),
        (
            "udp",
            V4_HOSTS,
            "x -> y udp dstport 5000 payload \"ping\"\n    y -> x udp payload \"pong\" wait 2ms",
        ),
        (
            "sctp",
            V4_HOSTS,
            "x -> y sctp srcport 2905 dstport 2905 vtag 0x12345678\n    y -> x sctp shutdownack wait 3ms",
        ),
    ];

    /// Runs one inline fixture through the roundtrip oracle (parse -> compile -> PCAPNG ->
    /// `reverse_pcap_bytes` -> re-parse -> re-compile), returning a protocol-tagged error message
    /// on fallback comments, frame-count drift, or relative-timestamp drift.
    fn roundtrip_fixture(proto: &str, hosts: &str, body: &str) -> Result<(), String> {
        let source =
            alloc::format!("{hosts}flow f(x, y) {{\n    {body}\n}}\ncapture {{ f(a, b) }}\n");
        let program = parse_program(&source)
            .map_err(|error| alloc::format!("{proto}: parse original failed: {error}"))?;
        let original_frames = compile_program(&program)
            .map_err(|error| alloc::format!("{proto}: compile original failed: {error}"))?;
        let pcap_bytes = frames_to_pcapng(&original_frames);

        let output = reverse_pcap_bytes(&pcap_bytes)
            .map_err(|error| alloc::format!("{proto}: reverse failed: {error}"))?;
        if output.frasm.contains("// [") {
            return Err(alloc::format!(
                "{proto}: unexpected fallback comment:\n{}",
                output.frasm
            ));
        }
        let reparsed_program = parse_program(&output.frasm).map_err(|error| {
            alloc::format!(
                "{proto}: re-parse failed: {error}\n--- FRASM ---\n{}",
                output.frasm
            )
        })?;
        let recompiled_frames = compile_program(&reparsed_program)
            .map_err(|error| alloc::format!("{proto}: re-compile failed: {error}"))?;
        if original_frames.len() != recompiled_frames.len() {
            return Err(alloc::format!(
                "{proto}: frame count mismatch ({} vs {})",
                original_frames.len(),
                recompiled_frames.len()
            ));
        }
        let original_base = original_frames
            .first()
            .map_or(0, |(_, timestamp_ns)| *timestamp_ns);
        let recompiled_base = recompiled_frames
            .first()
            .map_or(0, |(_, timestamp_ns)| *timestamp_ns);
        for (frame_index, ((_, original_ts), (_, recompiled_ts))) in original_frames
            .iter()
            .zip(recompiled_frames.iter())
            .enumerate()
        {
            let (original_delta, recompiled_delta) = (
                original_ts.saturating_sub(original_base),
                recompiled_ts.saturating_sub(recompiled_base),
            );
            if original_delta != recompiled_delta {
                return Err(alloc::format!(
                    "{proto}: relative timestamp mismatch on frame #{} ({original_delta} vs {recompiled_delta})",
                    frame_index + 1
                ));
            }
        }
        Ok(())
    }

    /// Verifies round-trip PCAPNG decompilation and recompilation across inline fixtures covering
    /// all 31 L2/L3/L4 protocols, reporting every failing protocol by name.
    #[test]
    fn test_l2_l3_l4_inline_roundtrip_oracle() {
        let failures: Vec<String> = L2_L3_L4_FIXTURES
            .iter()
            .filter_map(|(proto, hosts, body)| roundtrip_fixture(proto, hosts, body).err())
            .collect();
        assert!(
            failures.is_empty(),
            "L2/L3/L4 roundtrip oracle failed for {} protocol(s):\n{}",
            failures.len(),
            failures.join("\n")
        );
    }

    /// Verifies v3.0.0 strict-lowercase PCAPNG decompilation (`host1`/`host2`, zero `loop`,
    /// lowercase enum strings, SCTP `shutdownack`, and exact wire-literal case preservation).
    #[test]
    fn test_v2_strict_lowercase_reverse_roundtrip() {
        let src = r#"
host client { ip 10.10.0.1 mac 00:00:00:00:00:01 }
host server { ip 10.10.0.2 mac 00:00:00:00:00:02 }

flow v2_check(a, b) {
    a -> b qinq 100 innervlan 200 payload "QinQ-Body"
    a -> b tcp dstport 443 syn mss 1460 sackperm
    a -> b sctp srcport 2905 dstport 2905 vtag 0x12345678 shutdownack
    b -> a dns response txid 0x1122 qname "Api.Example.COM" qtype "aaaa" rdata 2001:db8::1 ansttl 60
    a -> b http get uri "/v2/HealthCheck" hosthdr "Api.Example.COM"
    a -> b modbus readcoils count 4
    b -> a s7comm rosctr "ackdata" setupcomm
    a -> b opcua msgtype "opn" chunktype "c"
    a -> b smb command "logoff" sessionid 0x42
}

capture {
    v2_check(client, server)
}
"#;
        let prog = parse_program(src).unwrap_or_else(|e| panic!("parse v2 fixture failed: {e}"));
        let orig_frames =
            compile_program(&prog).unwrap_or_else(|e| panic!("compile v2 fixture failed: {e}"));
        let pcap_bytes = frames_to_pcapng(&orig_frames);

        let out = reverse_pcap_bytes(&pcap_bytes)
            .unwrap_or_else(|e| panic!("reverse_pcap_bytes failed: {e}"));
        assert!(
            out.frasm.contains("host host1"),
            "expected host1:\n{}",
            out.frasm
        );
        assert!(
            out.frasm.contains("host host2"),
            "expected host2:\n{}",
            out.frasm
        );
        assert!(
            !out.frasm.contains("host_1"),
            "unexpected host_1:\n{}",
            out.frasm
        );
        assert!(
            !out.frasm.contains("loop "),
            "unexpected loop block:\n{}",
            out.frasm
        );
        assert!(
            !out.frasm.contains("// ["),
            "unexpected fallback comment:\n{}",
            out.frasm
        );
        assert!(
            out.frasm.contains("innervlan 200"),
            "expected innervlan:\n{}",
            out.frasm
        );
        assert!(
            out.frasm.contains("sackperm"),
            "expected sackperm:\n{}",
            out.frasm
        );
        assert!(
            out.frasm.contains("shutdownack"),
            "expected shutdownack:\n{}",
            out.frasm
        );
        assert!(
            out.frasm.contains("qtype \"aaaa\""),
            "expected lowercase qtype:\n{}",
            out.frasm
        );
        assert!(
            out.frasm.contains("Api.Example.COM"),
            "expected preserved domain case:\n{}",
            out.frasm
        );
        assert!(
            out.frasm.contains("/v2/HealthCheck"),
            "expected preserved URI case:\n{}",
            out.frasm
        );
        assert!(
            out.frasm.contains("rosctr \"ackdata\""),
            "expected lowercase rosctr:\n{}",
            out.frasm
        );
        assert!(
            out.frasm.contains("chunktype \"c\""),
            "expected lowercase chunktype:\n{}",
            out.frasm
        );
        assert!(
            out.frasm.contains("command \"logoff\""),
            "expected lowercase smb command:\n{}",
            out.frasm
        );

        let reprog = parse_program(&out.frasm)
            .unwrap_or_else(|e| panic!("re-parse failed: {e}\n{}", out.frasm));
        let reframes =
            compile_program(&reprog).unwrap_or_else(|e| panic!("re-compile failed: {e}"));
        assert_eq!(orig_frames.len(), reframes.len());
        for (idx, ((orig_b, _), (re_b, _))) in orig_frames.iter().zip(reframes.iter()).enumerate() {
            assert_eq!(orig_b, re_b, "wire frame mismatch on packet #{}", idx + 1);
        }
    }

    /// Verifies that all 50 Layer 7 protocols reverse-decompile to their native v3.0.0 lowercase
    /// protocol keywords without silently stepping down to `tcp`/`udp` + `hexpayload` in the oracle.
    #[test]
    fn test_all_50_l7_protocols_reverse_without_fallback() {
        let l7_protos = [
            "snmp1",
            "snmp2",
            "snmp3",
            "dns",
            "mdns",
            "dhcp",
            "ntp",
            "ptp",
            "radius",
            "tacacs",
            "syslog",
            "netflow",
            "ipfix",
            "sflow",
            "tftp",
            "ftp",
            "ssh",
            "telnet",
            "http",
            "http2",
            "grpc",
            "websocket",
            "tls",
            "quic",
            "stun",
            "sip",
            "rtp",
            "rtsp",
            "smtp",
            "imap",
            "pop3",
            "kerberos",
            "ldap",
            "smb",
            "nfs",
            "redis",
            "memcached",
            "mysql",
            "postgres",
            "mqtt",
            "coap",
            "amqp",
            "ssdp",
            "whois",
            "modbus",
            "bacnet",
            "dnp3",
            "s7comm",
            "ethernetip",
            "opcua",
        ];
        assert_eq!(l7_protos.len(), 50);

        let mut fallbacks = Vec::new();
        for proto in l7_protos {
            let src = alloc::format!(
                "host c {{ ip 10.20.0.1 mac 02:00:00:00:01:01 }}\n\
                 host s {{ ip 10.20.0.2 mac 02:00:00:00:01:02 }}\n\
                 flow f(a, b) {{ a -> b {proto} }}\n\
                 capture {{ f(c, s) }}\n"
            );
            let prog =
                parse_program(&src).unwrap_or_else(|e| panic!("parse failed for {proto}: {e}"));
            let orig_frames = compile_program(&prog)
                .unwrap_or_else(|e| panic!("compile failed for {proto}: {e}"));
            let pcap_bytes = frames_to_pcapng(&orig_frames);
            let out = reverse_pcap_bytes(&pcap_bytes)
                .unwrap_or_else(|e| panic!("reverse failed for {proto}: {e}"));

            let needle = alloc::format!(" {proto}");
            if !out.frasm.contains(&needle) || out.frasm.contains("hexpayload") {
                fallbacks.push((proto, out.frasm.clone()));
                continue;
            }

            let reprog = parse_program(&out.frasm)
                .unwrap_or_else(|e| panic!("re-parse failed for {proto}: {e}\n{}", out.frasm));
            let reframes = compile_program(&reprog)
                .unwrap_or_else(|e| panic!("re-compile failed for {proto}: {e}"));
            assert_eq!(orig_frames[0].0, reframes[0].0, "wire mismatch for {proto}");
        }
        assert!(
            fallbacks.is_empty(),
            "L7 protocols fell back ({} total): {:?}",
            fallbacks.len(),
            fallbacks.iter().map(|(p, _)| *p).collect::<Vec<_>>()
        );
    }

    /// Constructs a raw classic little-endian `.pcap` byte buffer with explicit header `snaplen`,
    /// `linktype`, and per-record `(payload, declared_incl_len, ts_sec)` tuples.
    fn build_raw_le_pcap(snaplen: u32, linktype: u32, records: &[(&[u8], u32, u32)]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(24 + records.len() * 32);
        buf.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.extend_from_slice(&4u16.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&snaplen.to_le_bytes());
        buf.extend_from_slice(&linktype.to_le_bytes());
        for &(data, incl_len, ts_sec) in records {
            buf.extend_from_slice(&ts_sec.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&incl_len.to_le_bytes());
            buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
            buf.extend_from_slice(data);
        }
        buf
    }

    /// Builds a minimal raw PCAPNG Section Header + Interface Description + optional Enhanced Packet
    /// buffer to validate `MAX_SNAPLEN` and 32-bit `captured_len + pad` wrap guards cleanly.
    fn build_raw_pcapng_header_probe(snaplen: u32, epb_captured_len: Option<u32>) -> Vec<u8> {
        let mut buf = Vec::with_capacity(80);
        // Section Header Block (28 bytes, LE BOM)
        buf.extend_from_slice(&[0x0A, 0x0D, 0x0D, 0x0A]);
        buf.extend_from_slice(&28u32.to_le_bytes());
        buf.extend_from_slice(&[0x4D, 0x3C, 0x2B, 0x1A]);
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&(-1i64).to_le_bytes());
        buf.extend_from_slice(&28u32.to_le_bytes());
        // Interface Description Block (20 bytes, Ethernet)
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&20u32.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&snaplen.to_le_bytes());
        buf.extend_from_slice(&20u32.to_le_bytes());
        if let Some(cap_len) = epb_captured_len {
            // Crafted Enhanced Packet Block header (32 bytes) without allocating `cap_len` payload bytes.
            buf.extend_from_slice(&6u32.to_le_bytes());
            buf.extend_from_slice(&32u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&0u64.to_le_bytes());
            buf.extend_from_slice(&cap_len.to_le_bytes());
            buf.extend_from_slice(&cap_len.to_le_bytes());
            buf.extend_from_slice(&32u32.to_le_bytes());
        }
        buf
    }

    /// Verifies container DoS/OOM guards (`MAX_CAPTURE_BYTES`, `MAX_SNAPLEN`, `MAX_REVERSE_FRAMES`).
    #[test]
    fn test_reverse_container_bounds_and_dos_guards() {
        assert_eq!(container::MAX_CAPTURE_BYTES, 256 * 1024 * 1024);
        assert_eq!(container::MAX_SNAPLEN, 262_144);
        assert_eq!(container::MAX_REVERSE_FRAMES, 100_000);

        let ok_read = container::read_bounded_capture(std::io::Cursor::new(&[0xab_u8; 32]), 32);
        assert_eq!(ok_read.as_ref().map(Vec::len), Ok(32));
        let over_read = container::read_bounded_capture(std::io::Cursor::new(&[0xab_u8; 33]), 32);
        assert!(over_read.is_err());

        let tiny_eth = [0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x88, 0xb5];
        let bad_snap_pcap = build_raw_le_pcap(container::MAX_SNAPLEN + 1, 1, &[(&tiny_eth, 14, 1)]);
        assert!(reverse_pcap_bytes(&bad_snap_pcap).is_err());

        let bad_incl_pcap =
            build_raw_le_pcap(65535, 1, &[(&tiny_eth, container::MAX_SNAPLEN + 1, 1)]);
        assert!(reverse_pcap_bytes(&bad_incl_pcap).is_err());

        let bad_idb_ng = build_raw_pcapng_header_probe(container::MAX_SNAPLEN + 1, None);
        assert!(reverse_pcap_bytes(&bad_idb_ng).is_err());

        let bad_epb_wrap_ng = build_raw_pcapng_header_probe(65535, Some(u32::MAX - 1));
        assert!(reverse_pcap_bytes(&bad_epb_wrap_ng).is_err());

        let mut too_many = Vec::with_capacity(24 + (container::MAX_REVERSE_FRAMES + 1) * 30);
        too_many.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
        too_many.extend_from_slice(&2u16.to_le_bytes());
        too_many.extend_from_slice(&4u16.to_le_bytes());
        too_many.extend_from_slice(&0i32.to_le_bytes());
        too_many.extend_from_slice(&0u32.to_le_bytes());
        too_many.extend_from_slice(&65535u32.to_le_bytes());
        too_many.extend_from_slice(&1u32.to_le_bytes());
        for i in 0..=container::MAX_REVERSE_FRAMES {
            too_many.extend_from_slice(&(i as u32).to_le_bytes());
            too_many.extend_from_slice(&0u32.to_le_bytes());
            too_many.extend_from_slice(&14u32.to_le_bytes());
            too_many.extend_from_slice(&14u32.to_le_bytes());
            too_many.extend_from_slice(&tiny_eth);
        }
        let max_frames_err = reverse_pcap_bytes(&too_many).expect_err("reject >100k frames");
        assert!(matches!(max_frames_err, CompilerError::BackendError(_)));
    }

    /// Verifies standard `LINKTYPE_LINUX_SLL2` (`276`), `IPV4` (`228`), `IPV6` (`229`), `NULL` (`0`),
    /// and `LOOP` (`108`) normalization.
    #[test]
    fn test_reverse_linktypes_sll2_and_l3_encapsulations() {
        let v4_prog = parse_program(
            "host a { ip 10.40.0.1 mac 00:11:22:33:44:01 }\n\
             host b { ip 10.40.0.2 mac 00:11:22:33:44:02 }\n\
             capture { a -> b dns query qname \"sll2.example\" qtype \"a\" }\n",
        )
        .expect("parse v4");
        let v4_eth = compile_program(&v4_prog).expect("compile v4")[0].0.clone();
        let v4_l3 = &v4_eth[14..];

        let v6_prog = parse_program(
            "host a { ip 2001:db8::10 }\n\
             host b { ip 2001:db8::20 }\n\
             capture { a -> b icmp echorequest id 17 seq 2 }\n",
        )
        .expect("parse v6");
        let v6_eth = compile_program(&v6_prog).expect("compile v6")[0].0.clone();
        let v6_l3 = &v6_eth[14..];

        // True tcpdump LINKTYPE_LINUX_SLL2 layout: pkt_type=0 at byte 10, halen=6 at byte 11, src MAC at 12..18.
        let mut sll2_real = alloc::vec![0u8; 20];
        sll2_real[0..2].copy_from_slice(&0x0800u16.to_be_bytes());
        sll2_real[10] = 0;
        sll2_real[11] = 6;
        sll2_real[12..18].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11]);
        sll2_real.extend_from_slice(v4_l3);
        let pcap_sll2 = build_raw_le_pcap(65535, 276, &[(&sll2_real, sll2_real.len() as u32, 1)]);
        let out_sll2 = reverse_pcap_bytes(&pcap_sll2).expect("reverse real SLL2");
        assert!(out_sll2.frasm.contains("aa:bb:cc:dd:ee:11"));
        let re_sll2 = compile_program(&parse_program(&out_sll2.frasm).expect("parse sll2"))
            .expect("compile sll2");
        assert_eq!(&re_sll2[0].0[14..], v4_l3);

        let mut null_v4 = 2u32.to_le_bytes().to_vec();
        null_v4.extend_from_slice(v4_l3);
        let mut loop_v6 = 24u32.to_be_bytes().to_vec();
        loop_v6.extend_from_slice(v6_l3);

        for (lt, body, expected_kw) in [
            (228u32, v4_l3.to_vec(), "dns query"),
            (229u32, v6_l3.to_vec(), "icmp echorequest"),
            (0u32, null_v4, "dns query"),
            (108u32, loop_v6, "icmp echorequest"),
        ] {
            let pcap = build_raw_le_pcap(65535, lt, &[(&body, body.len() as u32, 1)]);
            let out = reverse_pcap_bytes(&pcap).expect("reverse linktype");
            assert!(
                out.frasm.contains(expected_kw),
                "linktype {lt}:\n{}",
                out.frasm
            );
            let reframes = compile_program(&parse_program(&out.frasm).expect("reparse linktype"))
                .expect("recompile linktype");
            assert_eq!(reframes.len(), 1);
        }
    }

    /// Verifies `is_valid_raw_string_body` invalid-escape rejection and lossless PCAPNG `opt_comment` roundtripping.
    #[test]
    fn test_reverse_pcapng_opt_comment_and_raw_string_escape() {
        use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketOption;

        assert!(!is_valid_raw_string_body(r"foo\z"));
        assert!(!is_valid_raw_string_body(r"foo\xZZ"));
        assert!(!is_valid_raw_string_body(r"foo\u12"));
        assert!(!is_valid_raw_string_body(r"foo\uD800"));
        assert!(!is_valid_raw_string_body("trailing\\"));
        assert!(is_valid_raw_string_body("plain ascii text"));
        assert!(is_valid_raw_string_body(r#"quoted\"and\nnewline"#));

        let mut quoted = String::new();
        push_str_if(&mut quoted, "msg", r"foo\z", "");
        assert_eq!(quoted, " msg \"foo\\\\z\"");

        let src = r#"
host c { ip 10.70.0.1 mac 02:00:00:00:00:01 }
host s { ip 10.70.0.2 mac 02:00:00:00:00:02 }
capture {
    c -> s dns query qname "c.example" comment "probe \"alpha\"\nline2"
    s -> c dns response qname "c.example" comment "reply\\zok" wait 5ms
}
"#;
        let prog = parse_program(src).expect("parse comment source");
        let (orig_frames, _) =
            crate::backend::compile_program_with_metadata(&prog).expect("compile comment source");
        assert_eq!(
            orig_frames[0].comment.as_deref(),
            Some("probe \"alpha\"\nline2")
        );
        assert_eq!(orig_frames[1].comment.as_deref(), Some("reply\\zok"));

        let mut ng_buf = Vec::new();
        {
            let mut writer = PcapNgWriter::new(&mut ng_buf).expect("create PcapNgWriter");
            let idb = InterfaceDescriptionBlock {
                linktype: pcap_file::DataLink::ETHERNET,
                snaplen: 262_144,
                options: alloc::vec![InterfaceDescriptionOption::IfTsResol(
                    InterfaceTsResolution::NANO
                )],
            };
            writer
                .write_block(&Block::InterfaceDescription(idb))
                .expect("write IDB");
            for f in &orig_frames {
                let mut opts = Vec::new();
                if let Some(ref c) = f.comment {
                    opts.push(EnhancedPacketOption::Common(
                        pcap_file::pcapng::blocks::opt_common::CommonOption::Comment(
                            Cow::Borrowed(c.as_str()),
                        ),
                    ));
                }
                let epb = EnhancedPacketBlock {
                    interface_id: 0,
                    timestamp: Duration::from_nanos(f.timestamp_ns),
                    original_len: f.data.len() as u32,
                    data: Cow::Borrowed(&f.data),
                    options: opts,
                };
                writer
                    .write_block(&Block::EnhancedPacket(epb))
                    .expect("write EPB");
            }
        }

        let out = reverse_pcap_bytes(&ng_buf).expect("reverse commented PCAPNG");
        assert!(
            out.frasm.contains("comment "),
            "expected comment in:\n{}",
            out.frasm
        );
        let reprog = parse_program(&out.frasm).expect("reparse commented frasm");
        let (reframes, _) =
            crate::backend::compile_program_with_metadata(&reprog).expect("recompile commented");
        assert_eq!(reframes.len(), 2);
        for idx in 0..2 {
            assert_eq!(reframes[idx].data, orig_frames[idx].data);
            assert_eq!(reframes[idx].comment, orig_frames[idx].comment);
        }
    }

    /// Verifies distinct `hostN` creation when an IP changes MAC and `host_index + 1` MAC derivation parity.
    #[test]
    fn test_topology_mac_change_splits_hosts_and_derives_host_index_macs() {
        let split_src = r#"
host a1 { ip 10.50.0.1 mac 02:00:00:00:00:11 }
host b1 { ip 10.50.0.2 mac 02:00:00:00:00:22 }
host a2 { ip 10.50.0.1 mac 02:00:00:00:00:33 }
capture {
    a1 -> b1 udp dstport 5000 payload "one"
    a2 -> b1 udp dstport 5000 payload "two" wait 5ms
}
"#;
        let orig_split = compile_program(&parse_program(split_src).expect("parse split"))
            .expect("compile split");
        let out_split = reverse_pcap_bytes(&frames_to_pcapng(&orig_split)).expect("reverse split");
        assert_eq!(
            out_split.host_count, 3,
            "expected 3 hosts:\n{}",
            out_split.frasm
        );
        let re_split = compile_program(&parse_program(&out_split.frasm).expect("reparse split"))
            .expect("recompile split");
        for (i, ((o, _), (r, _))) in orig_split.iter().zip(re_split.iter()).enumerate() {
            assert_eq!(o, r, "split host frame #{i} mismatch");
        }

        let multi_src = r#"
host h1 { ip 10.60.0.1 }
host h2 { ip 10.60.0.2 }
host h3 { ip 10.60.0.3 }
capture {
    h1 -> h2 udp dstport 5001 payload "m1"
    h3 -> h1 udp dstport 5002 payload "m2" wait 5ms
}
"#;
        let orig_multi = compile_program(&parse_program(multi_src).expect("parse multi"))
            .expect("compile multi");
        assert_eq!(&orig_multi[1].0[6..12], &[0, 0, 0, 0, 0, 3]);
        let out_multi = reverse_pcap_bytes(&frames_to_pcapng(&orig_multi)).expect("reverse multi");
        assert_eq!(out_multi.host_count, 3);
        let re_multi = compile_program(&parse_program(&out_multi.frasm).expect("reparse multi"))
            .expect("recompile multi");
        for (i, ((o, _), (r, _))) in orig_multi.iter().zip(re_multi.iter()).enumerate() {
            assert_eq!(o, r, "multi-host frame #{i} mismatch");
        }
    }

    /// Verifies transport-class port isolation, post-teardown SYN port rotation, and `ptp`/`radius` server polarity.
    #[test]
    fn test_shadow_port_isolation_post_teardown_and_ptp() {
        let src = r#"
host c { ip 10.80.0.1 mac 02:00:00:00:00:01 }
host s { ip 10.80.0.2 mac 02:00:00:00:00:02 }
capture {
    c -> s tcp dstport 8443 syn
    s -> c tcp syn ack
    c -> s tcp fin ack
    c -> s tcp syn
    c -> s udp dstport 5353 payload "u"
    c -> s sctp dstport 3868 payload "s"
    c -> s ptp
    s -> c ptp followup
    c -> s radius
    s -> c radius accessaccept
}
"#;
        let orig_frames =
            compile_program(&parse_program(src).expect("parse shadow")).expect("compile shadow");
        let out = reverse_pcap_bytes(&frames_to_pcapng(&orig_frames)).expect("reverse shadow");
        assert!(
            !out.frasm.contains("// ["),
            "unexpected fallback:\n{}",
            out.frasm
        );
        let re_frames = compile_program(&parse_program(&out.frasm).expect("reparse shadow"))
            .expect("recompile shadow");
        assert_eq!(orig_frames.len(), re_frames.len());
        for (i, ((o, _), (r, _))) in orig_frames.iter().zip(re_frames.iter()).enumerate() {
            assert_eq!(o, r, "shadow state mismatch at packet #{}", i + 1);
        }
    }

    /// Verifies full lossless PCAP/PCAPNG round-trips for `ocsp`, `portmap`, and `bittorrent`.
    #[test]
    fn test_ocsp_portmap_bittorrent_roundtrip() {
        let src = r#"
host c { ip 10.90.0.1 mac 02:00:00:00:00:01 }
host s { ip 10.90.0.2 mac 02:00:00:00:00:02 }
capture {
    c -> s ocsp
    s -> c ocsp
    c -> s ocsp serial "0a1b" uri "/pkix/ocsp" hosthdr "ocsp.corp.test"
    s -> c ocsp certstatus revoked serial "80ff" issuerkeyhash "00112233445566778899aabbccddeeff00112233"
    s -> c ocsp certstatus unknown serial "010203"
    c -> s ocsp response certstatus good
    s -> c ocsp request uri "/rev"

    c -> s portmap
    s -> c portmap
    c -> s portmap null
    s -> c portmap null
    c -> s portmap set prog 100005 vers 1 prot 17 port 20048 xid 0xabcdef01
    c -> s portmap unset prog 100005 vers 1 prot 17
    c -> s portmap dump xid 42
    s -> c portmap dump prog 100005 vers 1 prot 17 port 20048
    c -> s portmap transport tcp
    s -> c portmap transport tcp port 2049

    c -> s bittorrent
    c -> s bittorrent infohash "0123456789abcdef0123456789abcdef01234567" peerid "2d5452333030302d313233343536373839303132"
    c -> s bittorrent keepalive
    c -> s bittorrent choke
    s -> c bittorrent unchoke
    c -> s bittorrent interested
    c -> s bittorrent have pieceindex 7
    c -> s bittorrent request pieceindex 7
    s -> c bittorrent piece pieceindex 7
    s -> c bittorrent piece pieceindex 3 payload "BLOCKDATA"

    c -> s ocsp transport sctp
    c -> s portmap transport sctp
    c -> s bittorrent keepalive transport sctp
}
"#;
        let orig_frames =
            compile_program(&parse_program(src).expect("parse pki/p2p")).expect("compile pki/p2p");
        let out = reverse_pcap_bytes(&frames_to_pcapng(&orig_frames)).expect("reverse pki/p2p");
        assert!(
            !out.frasm.contains("// ["),
            "unexpected fallback comment in decompiled output:\n{}",
            out.frasm
        );
        assert!(out.frasm.contains("ocsp"), "missing ocsp:\n{}", out.frasm);
        assert!(
            out.frasm.contains("portmap"),
            "missing portmap:\n{}",
            out.frasm
        );
        assert!(
            out.frasm.contains("bittorrent"),
            "missing bittorrent:\n{}",
            out.frasm
        );

        let re_frames = compile_program(&parse_program(&out.frasm).expect("reparse pki/p2p"))
            .expect("recompile pki/p2p");
        assert_eq!(orig_frames.len(), re_frames.len());
        for (i, ((o, _), (r, _))) in orig_frames.iter().zip(re_frames.iter()).enumerate() {
            assert_eq!(
                o,
                r,
                "roundtrip mismatch at packet #{}:\n{}",
                i + 1,
                out.frasm
            );
        }

        // IPv6 & custom-port signature fallback checks
        let src_v6 = r#"
host c6 { ip 2001:db8::1 }
host s6 { ip 2001:db8::2 }
capture {
    c6 -> s6 ocsp dstport 9000 serial "deadbeef"
    c6 -> s6 portmap dstport 9111
    c6 -> s6 bittorrent dstport 9881
}
"#;
        let orig_v6 =
            compile_program(&parse_program(src_v6).expect("parse v6")).expect("compile v6");
        let out_v6 = reverse_pcap_bytes(&frames_to_pcapng(&orig_v6)).expect("reverse v6");
        assert!(
            !out_v6.frasm.contains("// ["),
            "unexpected v6 fallback:\n{}",
            out_v6.frasm
        );
        let re_v6 = compile_program(&parse_program(&out_v6.frasm).expect("reparse v6"))
            .expect("recompile v6");
        assert_eq!(orig_v6.len(), re_v6.len());
        for (i, ((o, _), (r, _))) in orig_v6.iter().zip(re_v6.iter()).enumerate() {
            assert_eq!(o, r, "v6 mismatch at packet #{}", i + 1);
        }
    }

    /// Verifies exact forward/reverse PCAPNG roundtrip and universal carrier support across
    /// `zabbix`, `dtls`, `icap`, and `twamp` STAMP extensions.
    #[test]
    fn test_zabbix_dtls_icap_twamp_stamp_roundtrip() {
        let src = r#"
host c { ip 10.90.0.1 mac 02:00:00:00:00:01 }
host s { ip 10.90.0.2 mac 02:00:00:00:00:02 }
capture {
    s -> c zabbix
    s -> c zabbix request key "system.cpu.load"
    c -> s zabbix response
    c -> s zabbix response value "ZBX_NOTSUPPORTED"
    c -> s zabbix activechecks hostname "web-01"
    c -> s zabbix senderdata hostname "web-01" key "trap.metric" value "42"
    c -> s zabbix request transport sctp
    c -> s zabbix activechecks transport sctp hostname "sctp-node"
    c -> s dtls
    c -> s dtls clienthello sni "app.example.com" alpn "coap" ciphersuite 0xc030 cookie "01020304" seqnum 0x100000001
    s -> c dtls helloverifyrequest
    s -> c dtls helloverifyrequest cookie "aabbccdd"
    s -> c dtls serverhello ciphersuite 0x1301 alpn "h2"
    s -> c dtls certificate
    c -> s dtls finished
    c -> s dtls appdata
    s -> c dtls alert epoch 1 seqnum 7
    c -> s dtls clienthello dstport 5684
    c -> s dtls clienthello dstport 5349
    c -> s dtls clienthello dstport 853
    c -> s dtls clienthello dstport 6514
    c -> s dtls clienthello transport sctp
    c -> s icap
    c -> s icap options uri "icap://proxy.corp.local/custom"
    c -> s icap reqmod service "reqscan"
    c -> s icap respmod
    s -> c icap response status 204 istag "VER-2"
    c -> s icap options transport sctp
    c -> s twamp stamp
    c -> s twamp stamp ssid 100 tlvtype 1 tlvflags 0x80 tlvvalue "deadbeef"
    s -> c twamp reflector stamp ssid 100 tlvtype 1 tlvvalue "cafe"
    c -> s twamp stamp transport sctp ssid 7 tlvtype 2 tlvvalue "0102"
}
"#;
        let orig_frames =
            compile_program(&parse_program(src).expect("parse w1 mon/sec")).expect("compile w1");
        let out = reverse_pcap_bytes(&frames_to_pcapng(&orig_frames)).expect("reverse w1");
        assert!(
            !out.frasm.contains("// ["),
            "unexpected fallback:\n{}",
            out.frasm
        );
        assert!(out.frasm.contains("zabbix activechecks"), "{}", out.frasm);
        assert!(out.frasm.contains("zabbix senderdata"), "{}", out.frasm);
        assert!(
            out.frasm.contains("dtls helloverifyrequest"),
            "{}",
            out.frasm
        );
        assert!(out.frasm.contains("icap reqmod"), "{}", out.frasm);
        assert!(out.frasm.contains("twamp stamp"), "{}", out.frasm);
        let re_frames =
            compile_program(&parse_program(&out.frasm).expect("reparse w1")).expect("recompile w1");
        assert_eq!(orig_frames.len(), re_frames.len());
        for (i, ((o, _), (r, _))) in orig_frames.iter().zip(re_frames.iter()).enumerate() {
            assert_eq!(
                o,
                r,
                "w1 frame #{} mismatch\nreversed:\n{}",
                i + 1,
                out.frasm
            );
        }
    }

    /// Verifies exact forward/reverse PCAPNG roundtrip across `dccp`, `udplite`, TCP-AO/MPTCP
    /// options, and `transport dccp` / `transport udplite` universal carriers on Wave-1 L7s.
    #[test]
    fn test_wave1_l4_spine_and_universal_carriers_roundtrip() {
        let src = r#"
host c { ip 10.91.0.1 mac 02:00:00:00:01:01 }
host s { ip 10.91.0.2 mac 02:00:00:00:01:02 }
capture {
    c -> s dccp
    c -> s dccp request servicecode 0x12345678 seq 0x100000001 acknum 0x200000002 ccval 3 cscov 5
    s -> c dccp close resetcode 4
    c -> s udplite
    c -> s udplite coverage 8 payload "ULITE"
    c -> s tcp syn tcpao "01020304"
    s -> c tcp syn ack mptcp "05060708"
    c -> s dns transport dccp seq 42
    c -> s dns transport udplite
    c -> s zabbix request transport dccp
    s -> c zabbix response transport udplite
    c -> s dtls clienthello transport dccp
    c -> s dtls appdata transport udplite
    c -> s icap options transport dccp
    c -> s icap reqmod transport udplite
    c -> s ocsp transport dccp
    c -> s ocsp transport udplite
    c -> s portmap transport dccp
    c -> s portmap set transport udplite prog 100005 vers 1 prot 17 port 20048
    c -> s bittorrent keepalive transport dccp
    c -> s bittorrent have transport udplite pieceindex 7
    c -> s twamp stamp transport dccp ssid 7 tlvtype 2 tlvvalue "0102"
    c -> s twamp stamp transport udplite ssid 9 tlvtype 1 tlvvalue "abcd"
}
"#;
        let orig_frames =
            compile_program(&parse_program(src).expect("parse l4 spine")).expect("compile l4");
        let out = reverse_pcap_bytes(&frames_to_pcapng(&orig_frames)).expect("reverse l4");
        assert!(
            !out.frasm.contains("// ["),
            "unexpected fallback:\n{}",
            out.frasm
        );
        assert!(out.frasm.contains("dccp"), "{}", out.frasm);
        assert!(out.frasm.contains("udplite"), "{}", out.frasm);
        assert!(out.frasm.contains("tcpao"), "{}", out.frasm);
        assert!(out.frasm.contains("mptcp"), "{}", out.frasm);
        assert!(out.frasm.contains("transport dccp"), "{}", out.frasm);
        assert!(out.frasm.contains("transport udplite"), "{}", out.frasm);
        let re_frames =
            compile_program(&parse_program(&out.frasm).expect("reparse l4")).expect("recompile l4");
        assert_eq!(orig_frames.len(), re_frames.len());
        for (i, ((o, _), (r, _))) in orig_frames.iter().zip(re_frames.iter()).enumerate() {
            assert_eq!(
                o,
                r,
                "l4 spine frame #{} mismatch\nreversed:\n{}",
                i + 1,
                out.frasm
            );
        }
    }

    /// Verifies exact forward/reverse PCAPNG roundtrip across `cfm`, `eigrp`, `pcep`, `nhrp`,
    /// `babel`, `capwap`, `openvpn`, and `bfd sbfd`.
    #[test]
    fn test_wave1_l2_l3_net_roundtrip() {
        let src = r#"
host r1 { ip 10.92.0.1 mac 02:00:00:00:02:01 }
host r2 { ip 10.92.0.2 mac 02:00:00:00:02:02 }
capture {
    r1 -> r2 cfm
    r1 -> r2 cfm ccm mdlevel 3 mepid 42 maid "MA1" seqnum 7
    r1 -> r2 eigrp
    r1 -> r2 eigrp hello asnum 100 k1 1 holdtime 15
    r1 -> r2 eigrp update asnum 100 seq 9 acknum 8
    r1 -> r2 pcep
    r1 -> r2 pcep open sid 1 keepalive 30 deadtimer 120
    r2 -> r1 pcep pcrep
    r1 -> r2 nhrp
    r1 -> r2 nhrp resolutionreq reqid 99
    r1 -> r2 nhrp directip nbma 10.2.0.1 protoaddr 10.99.0.1
    r1 -> r2 babel
    r1 -> r2 babel hello seqno 12 interval 400
    r1 -> r2 babel update prefix 10.10.0.0 plen 24 metric 96
    r1 -> r2 capwap
    r1 -> r2 capwap discoveryreq wtpname "ap-floor1" seqnum 5
    r1 -> r2 capwap data
    r1 -> r2 openvpn
    r1 -> r2 openvpn hardresetclientv2 sessionid 0x1122334455667788 pktid 1 keyid 2
    r1 -> r2 openvpn datav2 peerid 0x123456
    r1 -> r2 bfd sbfd flags 0x40
}
"#;
        let orig_frames =
            compile_program(&parse_program(src).expect("parse l2/l3 net")).expect("compile net");
        let out = reverse_pcap_bytes(&frames_to_pcapng(&orig_frames)).expect("reverse net");
        assert!(
            !out.frasm.contains("// ["),
            "unexpected fallback:\n{}",
            out.frasm
        );
        for kw in [
            "cfm", "eigrp", "pcep", "nhrp", "babel", "capwap", "openvpn", "sbfd",
        ] {
            assert!(out.frasm.contains(kw), "missing {kw} in:\n{}", out.frasm);
        }
        let re_frames = compile_program(&parse_program(&out.frasm).expect("reparse net"))
            .expect("recompile net");
        assert_eq!(orig_frames.len(), re_frames.len());
        for (i, ((o, _), (r, _))) in orig_frames.iter().zip(re_frames.iter()).enumerate() {
            assert_eq!(
                o,
                r,
                "l2/l3 net frame #{} mismatch\nreversed:\n{}",
                i + 1,
                out.frasm
            );
        }
    }
}
