//! Classic libpcap (`.pcap`) and PCAP Next Generation (`PCAPNG`, `.pcapng`) serialization engine.
//!
//! This module emits standards-compliant `.pcap` and `.pcapng` network capture files over
//! Ethernet (`LINKTYPE_ETHERNET`, 262,144-byte snapshot length) pinned explicitly to deterministic
//! little-endian byte order (`Endianness::Little`). Output paths ending with `.pcap`
//! (case-insensitive) emit classic libpcap captures via [`serialize_classic_pcap`] (automatically
//! selecting nanosecond resolution when any frame timestamp contains sub-microsecond precision, or
//! microsecond resolution otherwise), while `.pcapng` and other extensions emit `PCAPNG` captures
//! with `IfTsResol(9)` nanosecond resolution via [`serialize_pcapng`] and
//! [`serialize_pcapng_with_metadata`].

use pcap_file::pcap::{PcapHeader, PcapPacket, PcapTsResolution, PcapWriter as ClassicPcapWriter};
use pcap_file::pcapng::PcapNgBlock;
use pcap_file::pcapng::PcapNgWriter;
use pcap_file::pcapng::blocks::enhanced_packet::{EnhancedPacketBlock, EnhancedPacketOption};
use pcap_file::pcapng::blocks::interface_description::{
    InterfaceDescriptionBlock, InterfaceDescriptionOption, InterfaceTsResolution,
};
use pcap_file::pcapng::blocks::name_resolution::{
    Ipv4Record, Ipv6Record, NameResolutionBlock, Record,
};
use pcap_file::pcapng::blocks::opt_common::CommonOption;
use pcap_file::{DataLink, Endianness};
use std::borrow::Cow;
use std::net::IpAddr;
use std::time::Duration;

/// Default capture snapshot length (256 KiB, matching modern Wireshark/dumpcap defaults).
const DEFAULT_SNAPLEN: u32 = 262_144;

/// Standard libpcap/PCAPNG link-layer header type for Ethernet II (`LINKTYPE_ETHERNET = 1`).
pub const LINKTYPE_ETHERNET: u32 = 1;

/// Standard libpcap/PCAPNG link-layer header type for Linux cooked capture v2 (`LINKTYPE_LINUX_SLL2 = 276`).
pub const LINKTYPE_LINUX_SLL2: u32 = 276;

/// Converts a raw numeric link-layer header type (`LINKTYPE_*`) into a `pcap_file::DataLink`.
fn datalink_from_u32(linktype: u32) -> DataLink {
    match linktype {
        LINKTYPE_ETHERNET => DataLink::ETHERNET,
        LINKTYPE_LINUX_SLL2 => DataLink::LINUX_SLL2,
        other => DataLink::from(other),
    }
}

/// Validates that all frames in a classic `.pcap` share a single `DataLink` and returns it.
fn resolve_single_classic_linktype(
    mut linktypes: impl Iterator<Item = u32>,
) -> Result<DataLink, String> {
    let Some(first) = linktypes.next() else {
        return Ok(DataLink::ETHERNET);
    };
    for next in linktypes {
        if next != first {
            return Err(alloc::format!(
                "Classic PCAP (.pcap) supports only a single linktype per file (found mixed linktypes {first} and {next}, such as Ethernet and LINUX_SLL2 for MCTP); emit a .pcapng file instead"
            ));
        }
    }
    Ok(datalink_from_u32(first))
}

/// Builds deterministic ordered PCAPNG `IDB` linktypes and a `raw_linktype -> interface_id` map.
///
/// Places `ETHERNET` (`1`) at interface `0` and `LINUX_SLL2` (`276`) at interface `1` when both
/// are present, `LINUX_SLL2` at interface `0` when captures are MCTP-only, and defaults to
/// `ETHERNET` at interface `0` for empty captures.
fn build_pcapng_interfaces(linktypes: &[u32]) -> (Vec<DataLink>, Vec<(u32, u32)>) {
    if linktypes.is_empty() {
        return (vec![DataLink::ETHERNET], vec![(LINKTYPE_ETHERNET, 0)]);
    }
    let has_eth = linktypes.contains(&LINKTYPE_ETHERNET);
    let has_sll2 = linktypes.contains(&LINKTYPE_LINUX_SLL2);
    let mut ordered_raw: Vec<u32> = Vec::new();
    if has_eth {
        ordered_raw.push(LINKTYPE_ETHERNET);
    }
    if has_sll2 {
        ordered_raw.push(LINKTYPE_LINUX_SLL2);
    }
    for &lt in linktypes {
        if !ordered_raw.contains(&lt) {
            ordered_raw.push(lt);
        }
    }
    let datalinks = ordered_raw.iter().copied().map(datalink_from_u32).collect();
    let map = ordered_raw
        .into_iter()
        .enumerate()
        .map(|(idx, lt)| (lt, idx as u32))
        .collect();
    (datalinks, map)
}

/// Looks up the PCAPNG `interface_id` for `linktype` inside `map`.
fn lookup_interface_id(map: &[(u32, u32)], linktype: u32) -> u32 {
    map.iter()
        .find_map(|&(lt, id)| (lt == linktype).then_some(id))
        .unwrap_or(0)
}

/// Returns `true` when `name` matches the reverse decompiler's synthetic `host<1..N>` identifiers.
fn is_synthetic_reverse_host_name(name: &str) -> bool {
    let Some(digits) = name.strip_prefix("host") else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
}

/// Validates that `packet_len` fits within the 262,144-byte capture `DEFAULT_SNAPLEN` bound.
fn checked_snaplen(packet_len: usize, container: &str) -> Result<u32, String> {
    if packet_len > DEFAULT_SNAPLEN as usize {
        return Err(alloc::format!(
            "Frame length ({packet_len} bytes) exceeds maximum {container} snaplen ({DEFAULT_SNAPLEN} bytes)"
        ));
    }
    u32::try_from(packet_len)
        .map_err(|_| alloc::format!("Frame exceeds maximum 32-bit {container} packet length"))
}

/// Serializes `(frame_bytes, timestamp_ns)` items into an in-memory classic libpcap (`.pcap`) buffer.
fn serialize_classic_pcap_slice<'a, I>(
    frames: I,
    count: usize,
    payload_hint: usize,
    datalink: DataLink,
) -> Result<Vec<u8>, String>
where
    I: Iterator<Item = (&'a [u8], u64)> + Clone,
{
    let ts_resolution = if frames
        .clone()
        .any(|(_, timestamp_ns)| timestamp_ns % 1_000 != 0)
    {
        PcapTsResolution::NanoSecond
    } else {
        PcapTsResolution::MicroSecond
    };
    let header = PcapHeader {
        datalink,
        snaplen: DEFAULT_SNAPLEN,
        ts_resolution,
        endianness: Endianness::Little,
        ..PcapHeader::default()
    };
    let mut buffer = Vec::with_capacity(24 + count * 16 + payload_hint);
    let mut writer = ClassicPcapWriter::with_header(&mut buffer, header)
        .map_err(|error| alloc::format!("Failed to initialize classic PCAP writer: {}", error))?;

    for (packet_data, ts_nanos_total) in frames {
        let orig_len = checked_snaplen(packet_data.len(), "PCAP")?;
        let packet = PcapPacket::new(
            Duration::from_nanos(ts_nanos_total),
            orig_len,
            Cow::Borrowed(packet_data),
        )
        .map_err(|error| alloc::format!("Invalid classic PCAP packet: {}", error))?;
        writer
            .write_packet(&packet)
            .map_err(|error| alloc::format!("Failed to write classic PCAP packet: {}", error))?;
    }
    Ok(buffer)
}

/// Serializes `(frame_bytes, timestamp_ns)` tuples into an in-memory classic libpcap (`.pcap`) buffer.
///
/// Uses `TsResolution::NanoSecond` if any frame timestamp is not an exact multiple of `1,000 ns`,
/// or `TsResolution::MicroSecond` otherwise, with `DataLink::ETHERNET` and `snaplen = 262144`.
///
/// # Examples
/// ```
/// use frameassembly::pcap::serialize_classic_pcap;
///
/// let bytes = serialize_classic_pcap(&[(vec![0u8; 60], 0)]).unwrap();
/// assert!(bytes.len() >= 24 + 16 + 60);
/// ```
///
/// # Errors
/// Returns a descriptive `String` error if header or packet serialization fails.
pub fn serialize_classic_pcap(frames: &[(Vec<u8>, u64)]) -> Result<Vec<u8>, String> {
    let payload_hint: usize = frames
        .iter()
        .map(|(frame_bytes, _)| frame_bytes.len())
        .sum();
    serialize_classic_pcap_slice(
        frames
            .iter()
            .map(|(frame_bytes, timestamp_ns)| (frame_bytes.as_slice(), *timestamp_ns)),
        frames.len(),
        payload_hint,
        DataLink::ETHERNET,
    )
}

/// Serializes `(frame_bytes, timestamp_ns, linktype)` tuples into an in-memory classic `.pcap`
/// buffer, rejecting mixed-linktype captures with an actionable `.pcapng` suggestion.
///
/// # Errors
/// Returns a descriptive `String` error if frames mix multiple linktypes or serialization fails.
pub fn serialize_classic_pcap_with_linktypes(
    frames: &[(Vec<u8>, u64, u32)],
) -> Result<Vec<u8>, String> {
    let datalink = resolve_single_classic_linktype(frames.iter().map(|(_, _, lt)| *lt))?;
    let payload_hint: usize = frames
        .iter()
        .map(|(frame_bytes, _, _)| frame_bytes.len())
        .sum();
    serialize_classic_pcap_slice(
        frames
            .iter()
            .map(|(frame_bytes, timestamp_ns, _)| (frame_bytes.as_slice(), *timestamp_ns)),
        frames.len(),
        payload_hint,
        datalink,
    )
}

/// Serializes frame slices with optional packet comments, per-frame linktypes, and host NRB records into `PCAPNG`.
fn serialize_pcapng_iter<'a, I>(
    frames: I,
    count: usize,
    payload_hint: usize,
    hosts: &[(String, IpAddr)],
    raw_linktypes: &[u32],
) -> Result<Vec<u8>, String>
where
    I: Iterator<Item = (&'a [u8], u64, Option<&'a str>, u32)>,
{
    let mut buffer = Vec::with_capacity(128 + count * 32 + payload_hint);
    let mut writer = PcapNgWriter::with_endianness(&mut buffer, Endianness::Little)
        .map_err(|error| alloc::format!("Failed to initialize PCAPNG writer: {}", error))?;

    let (interfaces, iface_map) = build_pcapng_interfaces(raw_linktypes);
    for linktype in interfaces {
        let interface = InterfaceDescriptionBlock {
            linktype,
            snaplen: DEFAULT_SNAPLEN,
            options: vec![InterfaceDescriptionOption::IfTsResol(
                InterfaceTsResolution::NANO,
            )],
        };
        writer
            .write_block(&interface.into_block())
            .map_err(|error| alloc::format!("Failed to write PCAPNG interface block: {}", error))?;
    }

    if !hosts.is_empty() {
        let mut records = Vec::with_capacity(hosts.len());
        for (name, ip) in hosts {
            if name.is_empty() || is_synthetic_reverse_host_name(name) {
                continue;
            }
            let record = match ip {
                IpAddr::V4(ipv4) => Record::Ipv4(Ipv4Record {
                    ip_addr: *ipv4,
                    names: vec![Cow::Borrowed(name.as_str())],
                }),
                IpAddr::V6(ipv6) => Record::Ipv6(Ipv6Record {
                    ip_addr: *ipv6,
                    names: vec![Cow::Borrowed(name.as_str())],
                }),
            };
            records.push(record);
        }
        if !records.is_empty() {
            let name_resolution_block = NameResolutionBlock {
                records,
                options: vec![],
            };
            writer
                .write_block(&name_resolution_block.into_block())
                .map_err(|error| {
                    alloc::format!("Failed to write PCAPNG name resolution block: {}", error)
                })?;
        }
    }

    for (packet_data, ts_nanos_total, comment, linktype) in frames {
        let original_len = checked_snaplen(packet_data.len(), "PCAPNG")?;
        let options = match comment {
            Some(text) if !text.is_empty() => {
                vec![EnhancedPacketOption::Common(CommonOption::Comment(
                    Cow::Borrowed(text),
                ))]
            }
            _ => vec![],
        };
        let interface_id = lookup_interface_id(&iface_map, linktype);
        let packet_block = EnhancedPacketBlock {
            interface_id,
            timestamp: Duration::from_nanos(ts_nanos_total),
            original_len,
            data: Cow::Borrowed(packet_data),
            options,
        };
        writer
            .write_block(&packet_block.into_block())
            .map_err(|error| alloc::format!("Failed to write PCAPNG packet block: {}", error))?;
    }
    Ok(buffer)
}

/// Serializes `(frame_bytes, timestamp_ns)` tuples into an in-memory `PCAPNG` (`.pcapng`) buffer.
///
/// Emits a `SectionHeaderBlock`, an Ethernet `InterfaceDescriptionBlock` (`snaplen = 262144`,
/// `IfTsResol(9)` nanosecond resolution), and one `EnhancedPacketBlock` per frame.
///
/// # Examples
/// ```
/// use frameassembly::pcap::serialize_pcapng;
///
/// let bytes = serialize_pcapng(&[(vec![0u8; 60], 0)]).unwrap();
/// assert_eq!(&bytes[0..4], &[0x0A, 0x0D, 0x0D, 0x0A]);
/// ```
///
/// # Errors
/// Returns a descriptive `String` error if block serialization fails.
pub fn serialize_pcapng(frames: &[(Vec<u8>, u64)]) -> Result<Vec<u8>, String> {
    let payload_hint: usize = frames
        .iter()
        .map(|(frame_bytes, _)| frame_bytes.len())
        .sum();
    serialize_pcapng_iter(
        frames.iter().map(|(frame_bytes, timestamp_ns)| {
            (
                frame_bytes.as_slice(),
                *timestamp_ns,
                None,
                LINKTYPE_ETHERNET,
            )
        }),
        frames.len(),
        payload_hint,
        &[],
        &[],
    )
}

/// Serializes `(frame_bytes, timestamp_ns, comment)` tuples into an in-memory `PCAPNG` buffer,
/// emitting a `NameResolutionBlock` for declared host IP mappings and per-packet `Comment` options.
///
/// # Errors
/// Returns a descriptive `String` error if block serialization fails.
pub fn serialize_pcapng_with_metadata(
    frames: &[(Vec<u8>, u64, Option<String>)],
    hosts: &[(String, IpAddr)],
) -> Result<Vec<u8>, String> {
    let payload_hint: usize = frames
        .iter()
        .map(|(frame_bytes, _, _)| frame_bytes.len())
        .sum();
    serialize_pcapng_iter(
        frames.iter().map(|(frame_bytes, timestamp_ns, comment)| {
            (
                frame_bytes.as_slice(),
                *timestamp_ns,
                comment.as_deref(),
                LINKTYPE_ETHERNET,
            )
        }),
        frames.len(),
        payload_hint,
        hosts,
        &[],
    )
}

/// Serializes `(frame_bytes, timestamp_ns, comment, linktype)` tuples into a multi-IDB `PCAPNG`
/// buffer emitting one `InterfaceDescriptionBlock` per distinct `linktype`.
///
/// # Errors
/// Returns a descriptive `String` error if block serialization fails.
pub fn serialize_pcapng_with_linktypes(
    frames: &[(Vec<u8>, u64, Option<String>, u32)],
    hosts: &[(String, IpAddr)],
) -> Result<Vec<u8>, String> {
    let payload_hint: usize = frames
        .iter()
        .map(|(frame_bytes, _, _, _)| frame_bytes.len())
        .sum();
    let linktypes: Vec<u32> = frames.iter().map(|(_, _, _, lt)| *lt).collect();
    serialize_pcapng_iter(
        frames
            .iter()
            .map(|(frame_bytes, timestamp_ns, comment, lt)| {
                (
                    frame_bytes.as_slice(),
                    *timestamp_ns,
                    comment.as_deref(),
                    *lt,
                )
            }),
        frames.len(),
        payload_hint,
        hosts,
        &linktypes,
    )
}

/// Writes `(frame_bytes, timestamp_ns)` tuples to `path`, selecting classic libpcap (`.pcap`) when
/// `path` ends with `.pcap` (case-insensitive) and `PCAPNG` otherwise.
///
/// # Errors
/// Returns a descriptive `String` error if serialization or file writing fails.
pub fn write_capture_file(frames: &[(Vec<u8>, u64)], path: &str) -> Result<(), String> {
    let is_classic_pcap =
        path.len() >= 5 && path.as_bytes()[path.len() - 5..].eq_ignore_ascii_case(b".pcap");
    let bytes = if is_classic_pcap {
        serialize_classic_pcap(frames)?
    } else {
        serialize_pcapng(frames)?
    };
    std::fs::write(path, &bytes)
        .map_err(|error| alloc::format!("Failed to write capture file '{}': {}", path, error))
}

/// Writes `(frame_bytes, timestamp_ns, comment)` tuples and host IP mappings to `path`, selecting
/// classic libpcap (`.pcap`) when `path` ends with `.pcap` (case-insensitive) and metadata-rich
/// `PCAPNG` otherwise.
///
/// # Errors
/// Returns a descriptive `String` error if serialization or file writing fails.
pub fn write_capture_file_with_metadata(
    frames: &[(Vec<u8>, u64, Option<String>)],
    hosts: &[(String, IpAddr)],
    path: &str,
) -> Result<(), String> {
    let is_classic_pcap =
        path.len() >= 5 && path.as_bytes()[path.len() - 5..].eq_ignore_ascii_case(b".pcap");
    let bytes = if is_classic_pcap {
        let payload_hint: usize = frames
            .iter()
            .map(|(frame_bytes, _, _)| frame_bytes.len())
            .sum();
        serialize_classic_pcap_slice(
            frames
                .iter()
                .map(|(frame_bytes, timestamp_ns, _)| (frame_bytes.as_slice(), *timestamp_ns)),
            frames.len(),
            payload_hint,
            DataLink::ETHERNET,
        )?
    } else {
        serialize_pcapng_with_metadata(frames, hosts)?
    };
    std::fs::write(path, &bytes)
        .map_err(|error| alloc::format!("Failed to write capture file '{}': {}", path, error))
}

/// Writes `(frame_bytes, timestamp_ns, comment, linktype)` tuples and host IP mappings to `path`,
/// emitting single-linktype classic `.pcap` (rejecting mixed linktypes) or multi-IDB `PCAPNG`.
///
/// # Errors
/// Returns a descriptive `String` error if mixed linktypes target `.pcap` or writing fails.
pub fn write_capture_file_with_linktypes(
    frames: &[(Vec<u8>, u64, Option<String>, u32)],
    hosts: &[(String, IpAddr)],
    path: &str,
) -> Result<(), String> {
    let is_classic_pcap =
        path.len() >= 5 && path.as_bytes()[path.len() - 5..].eq_ignore_ascii_case(b".pcap");
    let bytes = if is_classic_pcap {
        let datalink = resolve_single_classic_linktype(frames.iter().map(|(_, _, _, lt)| *lt))?;
        let payload_hint: usize = frames
            .iter()
            .map(|(frame_bytes, _, _, _)| frame_bytes.len())
            .sum();
        serialize_classic_pcap_slice(
            frames
                .iter()
                .map(|(frame_bytes, timestamp_ns, _, _)| (frame_bytes.as_slice(), *timestamp_ns)),
            frames.len(),
            payload_hint,
            datalink,
        )?
    } else {
        serialize_pcapng_with_linktypes(frames, hosts)?
    };
    std::fs::write(path, &bytes)
        .map_err(|error| alloc::format!("Failed to write capture file '{}': {}", path, error))
}

/// Unit tests for classic libpcap and PCAPNG serialization headers and metadata blocks.
#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test assertions"
)]
mod tests {
    use super::*;
    use core::net::Ipv4Addr;

    /// Verifies microsecond and nanosecond magic bytes in classic libpcap output.
    #[test]
    fn test_serialize_classic_pcap_usec_and_nsec_magic() {
        let usec_pcap = serialize_classic_pcap(&[(vec![0u8; 60], 1_000_000)]).unwrap();
        assert!(matches!(
            &usec_pcap[0..4],
            [0xd4, 0xc3, 0xb2, 0xa1] | [0xa1, 0xb2, 0xc3, 0xd4]
        ));

        let nsec_pcap = serialize_classic_pcap(&[(vec![0u8; 60], 1_500)]).unwrap();
        assert!(matches!(
            &nsec_pcap[0..4],
            [0x4d, 0x3c, 0xb2, 0xa1] | [0xa1, 0xb2, 0x3c, 0x4d]
        ));
    }

    /// Verifies PCAPNG section header magic bytes plus NRB and per-packet comment blocks.
    #[test]
    fn test_serialize_pcapng_shb_magic_and_metadata_blocks() {
        let pcapng_bytes = serialize_pcapng(&[(vec![0u8; 60], 0)]).unwrap();
        assert_eq!(&pcapng_bytes[0..4], &[0x0A, 0x0D, 0x0D, 0x0A]);

        let frames = vec![(vec![0u8; 60], 1_000, Some("SYN probe".to_string()))];
        let hosts = vec![("cli".to_string(), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))];
        let metadata_pcapng = serialize_pcapng_with_metadata(&frames, &hosts).unwrap();
        assert_eq!(&metadata_pcapng[0..4], &[0x0A, 0x0D, 0x0D, 0x0A]);
        assert!(metadata_pcapng.windows(3).any(|window| window == b"cli"));
        assert!(
            metadata_pcapng
                .windows(9)
                .any(|window| window == b"SYN probe")
        );
    }
}
