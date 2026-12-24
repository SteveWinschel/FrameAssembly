//! Shared test helpers, RAII temporary file/directory guards, packet dissectors,
//! and in-memory capture round-trip utilities for `tests/integration/`.

#![allow(
    dead_code,
    reason = "shared integration test helpers used across multiple sibling test modules"
)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use frameassembly::backend::compile_program;
use frameassembly::error::CompilerError;
use frameassembly::inspect::format_packet_ladder;
use frameassembly::parser::{parse_program, validate_semantics};
use frameassembly::pcap::{serialize_classic_pcap, serialize_pcapng};
use frameassembly::reverse::reverse_pcap_bytes;

/// Monotonic atomic counter ensuring unique temporary file and directory names across threads.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// RAII temporary directory guard created under `std::env::temp_dir()`, removed recursively on drop.
pub struct TempDir {
    /// Absolute path to the isolated temporary directory.
    path: PathBuf,
}

impl TempDir {
    /// Creates a new uniquely named directory under `std::env::temp_dir()`.
    pub fn new(prefix: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir_name = format!("frasm_test_{}_{}_{}", prefix, std::process::id(), id);
        let path = std::env::temp_dir().join(dir_name);
        fs::create_dir_all(&path).expect("failed to create temporary test directory");
        Self { path }
    }

    /// Joins a relative child path onto this temporary directory.
    pub fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }

    /// Borrows the underlying directory [`Path`].
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// RAII temporary file path guard created under `std::env::temp_dir()`, removed on drop.
pub struct TempPath {
    /// Absolute path to the guarded temporary file.
    path: PathBuf,
}

impl TempPath {
    /// Allocates a unique temporary file path in `std::env::temp_dir()` without creating the file.
    pub fn new(prefix: &str, ext: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let file_name = format!(
            "frasm_test_{}_{}_{}_{}.{}",
            prefix,
            std::process::id(),
            id,
            nanos,
            ext
        );
        Self {
            path: std::env::temp_dir().join(file_name),
        }
    }

    /// Borrows the guarded file [`Path`].
    pub fn as_path(&self) -> &Path {
        &self.path
    }

    /// Returns the guarded path as a UTF-8 `&str`.
    pub fn as_str(&self) -> &str {
        self.path
            .to_str()
            .expect("temporary test path must be UTF-8")
    }
}

impl AsRef<Path> for TempPath {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Context holding raw synthesized Ethernet frame bytes for packet assertions.
#[derive(Debug, Clone)]
pub struct PacketContext {
    /// Raw Ethernet frame byte buffer.
    pub raw: Vec<u8>,
}

impl PacketContext {
    /// Extracts the 16-bit big-endian Ethernet EtherType at byte offset `12..14`.
    pub fn ethertype(&self) -> Option<u16> {
        (self.raw.len() >= 14).then(|| u16::from_be_bytes([self.raw[12], self.raw[13]]))
    }

    /// Extracts the 6-byte Ethernet source MAC address at byte offset `6..12`.
    pub fn src_mac(&self) -> Option<[u8; 6]> {
        self.raw.get(6..12).and_then(|s| s.try_into().ok())
    }

    /// Extracts the 6-byte Ethernet destination MAC address at byte offset `0..6`.
    pub fn dst_mac(&self) -> Option<[u8; 6]> {
        self.raw.get(0..6).and_then(|d| d.try_into().ok())
    }
}

/// Dissected TCP packet details extracted from an Ethernet frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DissectedTcpPacket {
    /// Source IP address.
    pub src_ip: IpAddr,
    /// Destination IP address.
    pub dst_ip: IpAddr,
    /// Source TCP port.
    pub src_port: u16,
    /// Destination TCP port.
    pub dst_port: u16,
    /// TCP sequence number.
    pub seq: u32,
    /// TCP acknowledgment number.
    pub ack: u32,
    /// TCP header flags byte (`SYN=0x02`, `ACK=0x10`, `PSH=0x08`, `FIN=0x01`, `RST=0x04`).
    pub flags: u8,
    /// TCP payload bytes.
    pub payload: Vec<u8>,
}

/// Parses, semantically validates, and compiles a `.frasm` program into `(frame_bytes, timestamp_ns)` pairs.
pub fn compile_frames(src: &str) -> Vec<(Vec<u8>, u64)> {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    validate_semantics(&prog, src).unwrap_or_else(|e| panic!("semantic check failed: {e}\n{src}"));
    compile_program(&prog).unwrap_or_else(|e| panic!("compile failed: {e}\n{src}"))
}

/// Parses, validates, and compiles a `.frasm` program into raw Ethernet frame byte vectors.
pub fn compile_raw_frames(src: &str) -> Vec<Vec<u8>> {
    compile_frames(src)
        .into_iter()
        .map(|(bytes, _)| bytes)
        .collect()
}

/// Parses, validates, and compiles a `.frasm` program into `Result<Vec<Vec<u8>>, String>`.
pub fn try_compile_raw_frames(src: &str) -> Result<Vec<Vec<u8>>, String> {
    let program = parse_program(src).map_err(|e| format!("Parse error: {e:?}"))?;
    let frames = compile_program(&program).map_err(|e| format!("Compile error: {e}"))?;
    Ok(frames.into_iter().map(|(bytes, _)| bytes).collect())
}

/// Parses, validates, compiles `src`, and renders both wire-inferred and AST-tagged packet ladders.
pub fn compile_with_ladders(src: &str) -> (Vec<(Vec<u8>, u64)>, String, String) {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e:?}\n{src}"));
    validate_semantics(&prog, src)
        .unwrap_or_else(|e| panic!("semantic check failed: {e:?}\n{src}"));
    let frames = compile_program(&prog).unwrap_or_else(|e| panic!("compile failed: {e}\n{src}"));
    assert!(!frames.is_empty(), "program emitted zero frames:\n{src}");
    let wire_ladder = format_packet_ladder(&frames, &[]);
    let ast_ladder = format_packet_ladder(&frames, &prog.emitted_protocols());
    (frames, wire_ladder, ast_ladder)
}

/// Compiles a `.frasm` script in memory via [`compile_program`] and invokes `verifier` on the resulting packets.
pub fn run_e2e_test<F>(script: &str, verifier: F)
where
    F: FnOnce(&[PacketContext]),
{
    let frames = compile_frames(script);
    assert!(
        !frames.is_empty(),
        "Compiled program must emit at least one packet"
    );
    let contexts: Vec<PacketContext> = frames
        .into_iter()
        .map(|(raw, _)| PacketContext { raw })
        .collect();
    verifier(&contexts);
}

/// Dissects an Ethernet frame containing an IPv4 or IPv6 TCP packet.
pub fn dissect_tcp_frame(raw: &[u8]) -> Option<DissectedTcpPacket> {
    if raw.len() < 14 {
        return None;
    }
    let mut offset = 14;
    let mut ethertype = u16::from_be_bytes([raw[12], raw[13]]);
    if ethertype == 0x8100 && raw.len() >= 18 {
        ethertype = u16::from_be_bytes([raw[16], raw[17]]);
        offset = 18;
    }

    let (src_ip, dst_ip, l4_proto, ip_payload_offset) = match ethertype {
        0x0800 => {
            if raw.len() < offset + 20 {
                return None;
            }
            let ihl = ((raw[offset] & 0x0F) * 4) as usize;
            let proto = raw[offset + 9];
            let mut s = [0u8; 4];
            s.copy_from_slice(&raw[offset + 12..offset + 16]);
            let mut d = [0u8; 4];
            d.copy_from_slice(&raw[offset + 16..offset + 20]);
            (
                IpAddr::V4(Ipv4Addr::from(s)),
                IpAddr::V4(Ipv4Addr::from(d)),
                proto,
                offset + ihl,
            )
        }
        0x86DD => {
            if raw.len() < offset + 40 {
                return None;
            }
            let proto = raw[offset + 6];
            let mut s = [0u8; 16];
            s.copy_from_slice(&raw[offset + 8..offset + 24]);
            let mut d = [0u8; 16];
            d.copy_from_slice(&raw[offset + 24..offset + 40]);
            (
                IpAddr::V6(Ipv6Addr::from(s)),
                IpAddr::V6(Ipv6Addr::from(d)),
                proto,
                offset + 40,
            )
        }
        _ => return None,
    };

    if l4_proto != 6 || raw.len() < ip_payload_offset + 20 {
        return None;
    }

    let tcp_raw = &raw[ip_payload_offset..];
    let src_port = u16::from_be_bytes([tcp_raw[0], tcp_raw[1]]);
    let dst_port = u16::from_be_bytes([tcp_raw[2], tcp_raw[3]]);
    let seq = u32::from_be_bytes([tcp_raw[4], tcp_raw[5], tcp_raw[6], tcp_raw[7]]);
    let ack = u32::from_be_bytes([tcp_raw[8], tcp_raw[9], tcp_raw[10], tcp_raw[11]]);
    let data_offset = ((tcp_raw[12] >> 4) * 4) as usize;
    let flags = tcp_raw[13];
    let payload = if tcp_raw.len() > data_offset {
        tcp_raw[data_offset..].to_vec()
    } else {
        Vec::new()
    };

    Some(DissectedTcpPacket {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        seq,
        ack,
        flags,
        payload,
    })
}

/// Compiles a `.frasm` script in memory and dissects every emitted frame as TCP.
pub fn compile_and_dissect_tcp(script: &str) -> Vec<DissectedTcpPacket> {
    compile_raw_frames(script)
        .iter()
        .map(|f| dissect_tcp_frame(f).expect("Frame must be a valid TCP packet"))
        .collect()
}

/// Reads all packet buffers from an on-disk classic `.pcap` or `.pcapng` capture file.
pub fn read_capture_frames(path: &Path) -> Result<Vec<Vec<u8>>, String> {
    let bytes =
        fs::read(path).map_err(|e| format!("Failed to read PCAP file {}: {e}", path.display()))?;
    let mut frames = Vec::new();
    if bytes.starts_with(&[0x0A, 0x0D, 0x0D, 0x0A]) {
        let mut reader = pcap_file::pcapng::PcapNgReader::new(std::io::Cursor::new(bytes))
            .map_err(|e| format!("Failed to create PCAPNG reader: {e}"))?;
        while let Some(block) = reader.next_block() {
            let (block, _state) = block.map_err(|e| format!("Failed to read block: {e}"))?;
            if let pcap_file::pcapng::Block::EnhancedPacket(epb) = block {
                frames.push(epb.data.to_vec());
            }
        }
    } else {
        let mut reader = pcap_file::pcap::PcapReader::new(std::io::Cursor::new(bytes))
            .map_err(|e| format!("Failed to create classic PCAP reader: {e}"))?;
        while let Some(pkt) = reader.next_packet() {
            let pkt = pkt.map_err(|e| format!("Failed to read classic PCAP packet: {e}"))?;
            frames.push(pkt.data().to_vec());
        }
    }
    Ok(frames)
}

/// Extracts `(ip_proto, ttl, l3_payload)` from an Ethernet II + IPv4 frame.
pub fn ipv4_l3_parts(frame: &[u8]) -> (u8, u8, &[u8]) {
    assert_eq!(&frame[12..14], &[0x08, 0x00], "expected IPv4 EtherType");
    let ihl = usize::from(frame[14] & 0x0F) * 4;
    assert!(ihl >= 20 && 14 + ihl <= frame.len());
    (frame[23], frame[22], &frame[14 + ihl..])
}

/// Extracts `(next_hdr, hop_limit, l3_payload)` from an Ethernet II + IPv6 frame without extension headers.
pub fn ipv6_l3_parts(frame: &[u8]) -> (u8, u8, &[u8]) {
    assert_eq!(&frame[12..14], &[0x86, 0xDD], "expected IPv6 EtherType");
    assert!(frame.len() >= 54);
    (frame[20], frame[21], &frame[54..])
}

/// Extracts `(sport, dport, l7_payload)` from an IPv4 UDP frame.
pub fn ipv4_udp_parts(frame: &[u8]) -> (u16, u16, &[u8]) {
    let (proto, _ttl, l4) = ipv4_l3_parts(frame);
    assert_eq!(proto, 17, "expected IPv4 UDP protocol 17");
    (
        u16::from_be_bytes([l4[0], l4[1]]),
        u16::from_be_bytes([l4[2], l4[3]]),
        &l4[8..],
    )
}

/// Extracts `(sport, dport, l7_payload)` from an IPv6 UDP frame.
pub fn ipv6_udp_parts(frame: &[u8]) -> (u16, u16, &[u8]) {
    let (next_hdr, _hl, l4) = ipv6_l3_parts(frame);
    assert_eq!(next_hdr, 17, "expected IPv6 Next Header 17 (UDP)");
    (
        u16::from_be_bytes([l4[0], l4[1]]),
        u16::from_be_bytes([l4[2], l4[3]]),
        &l4[8..],
    )
}

/// Extracts `(sport, dport, l7_payload)` from an IPv4 TCP frame accounting for TCP Data Offset.
pub fn ipv4_tcp_parts(frame: &[u8]) -> (u16, u16, &[u8]) {
    let (proto, _ttl, l4) = ipv4_l3_parts(frame);
    assert_eq!(proto, 6, "expected IPv4 TCP protocol 6");
    let hdr_len = usize::from(l4[12] >> 4) * 4;
    assert!(hdr_len >= 20 && hdr_len <= l4.len());
    (
        u16::from_be_bytes([l4[0], l4[1]]),
        u16::from_be_bytes([l4[2], l4[3]]),
        &l4[hdr_len..],
    )
}

/// Extracts `(ip_proto, src_port, dst_port, l4_payload)` from an IPv4 Ethernet II frame.
pub fn ipv4_transport_parts(frame: &[u8]) -> (u8, u16, u16, &[u8]) {
    let (proto, _, l4) = ipv4_l3_parts(frame);
    let sp = u16::from_be_bytes([l4[0], l4[1]]);
    let dp = u16::from_be_bytes([l4[2], l4[3]]);
    let body = match proto {
        6 => {
            let doff = usize::from(l4[12] >> 4) * 4;
            &l4[doff..]
        }
        17 => &l4[8..],
        132 => &l4[12..],
        _ => l4,
    };
    (proto, sp, dp, body)
}

/// Checks whether `haystack` contains the contiguous byte slice `needle`.
pub fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Asserts that a `.frasm` script fails validation with a [`CompilerError::SemanticError`] matching a substring.
pub fn assert_semantic_error(script: &str, expected_substring: &str) {
    let err = parse_program(script).expect_err("Script must fail semantic validation");
    match err {
        CompilerError::SemanticError { message, span, .. } => {
            assert!(
                message.contains(expected_substring),
                "Expected error message containing '{expected_substring}', but got '{message}'"
            );
            assert!(
                span.1 > 0,
                "SemanticError span length must be > 0 (got length {})",
                span.1
            );
        }
        other => panic!("Expected CompilerError::SemanticError, got {other:?}"),
    }
}

/// Asserts that a `.frasm` script fails parsing with a [`CompilerError::ParseError`] matching a substring.
pub fn assert_parse_error(script: &str, expected_substring: &str) {
    let err = parse_program(script).expect_err("Script must fail parsing");
    match err {
        CompilerError::ParseError { message, span, .. } => {
            assert!(
                message.contains(expected_substring),
                "Expected error message containing '{expected_substring}', but got '{message}'"
            );
            assert!(
                span.1 > 0,
                "ParseError span length must be > 0 (got length {})",
                span.1
            );
        }
        other => panic!("Expected CompilerError::ParseError, got {other:?}"),
    }
}

/// Parses and returns the diagnostic error string for an invalid `.frasm` program.
pub fn parse_err_string(src: &str) -> String {
    let err = parse_program(src).expect_err("expected parse_program to reject invalid input");
    err.to_string()
}

/// Asserts that `src` fails either parsing or semantic validation with an error mentioning `needle`.
pub fn assert_rejected_with(src: &str, needle: &str) {
    let msg = match parse_program(src) {
        Err(e) => format!("{e:?}"),
        Ok(prog) => match validate_semantics(&prog, src) {
            Err(e) => format!("{e:?}"),
            Ok(()) => panic!("expected source to fail validation ({needle}):\n{src}"),
        },
    };
    assert!(
        msg.to_ascii_lowercase()
            .contains(&needle.to_ascii_lowercase()),
        "expected error mentioning `{needle}`, got `{msg}`\nsource:\n{src}"
    );
}

/// Compiles `src`, round-trips through classic `.pcap` and `.pcapng` via [`serialize_classic_pcap`]
/// and [`serialize_pcapng`], checks reverse output hygiene, and verifies byte-identical recompilation.
pub fn assert_pcap_and_pcapng_roundtrip(
    label: &str,
    src: &str,
    allow_hexpayload: bool,
    check_exact_bytes: bool,
) -> String {
    let prog =
        parse_program(src).unwrap_or_else(|e| panic!("[{label}] parse failed: {e:?}\n{src}"));
    validate_semantics(&prog, src)
        .unwrap_or_else(|e| panic!("[{label}] semantic check failed: {e:?}\n{src}"));
    let orig_frames =
        compile_program(&prog).unwrap_or_else(|e| panic!("[{label}] compile failed: {e}\n{src}"));

    let pcap = serialize_classic_pcap(&orig_frames)
        .unwrap_or_else(|e| panic!("[{label}] serialize_classic_pcap failed: {e}"));
    let pcapng = serialize_pcapng(&orig_frames)
        .unwrap_or_else(|e| panic!("[{label}] serialize_pcapng failed: {e}"));
    assert_eq!(&pcapng[0..4], &[0x0A, 0x0D, 0x0D, 0x0A]);

    let mut first_frasm = String::new();
    for (fmt_name, cap_bytes) in [("pcap", pcap), ("pcapng", pcapng)] {
        let reversed = reverse_pcap_bytes(&cap_bytes)
            .unwrap_or_else(|e| panic!("[{label}/{fmt_name}] reverse_pcap_bytes failed: {e}"));
        assert_eq!(
            reversed.packet_count,
            orig_frames.len(),
            "[{label}/{fmt_name}] packet count mismatch"
        );
        if !allow_hexpayload {
            assert!(
                !reversed.frasm.contains("hexpayload"),
                "[{label}/{fmt_name}] unexpected hexpayload step-down:\n{}",
                reversed.frasm
            );
        }

        let reprog = parse_program(&reversed.frasm).unwrap_or_else(|e| {
            panic!(
                "[{label}/{fmt_name}] re-parse failed: {e:?}\n{}",
                reversed.frasm
            )
        });
        validate_semantics(&reprog, &reversed.frasm).unwrap_or_else(|e| {
            panic!(
                "[{label}/{fmt_name}] re-validate failed: {e:?}\n{}",
                reversed.frasm
            )
        });
        let reframes = compile_program(&reprog).unwrap_or_else(|e| {
            panic!(
                "[{label}/{fmt_name}] re-compile failed: {e}\n{}",
                reversed.frasm
            )
        });
        assert_eq!(
            orig_frames.len(),
            reframes.len(),
            "[{label}/{fmt_name}] recompiled frame count mismatch"
        );
        if check_exact_bytes {
            let orig_t0 = orig_frames[0].1;
            let re_t0 = reframes[0].1;
            for (idx, ((ob, ot), (rb, rt))) in orig_frames.iter().zip(reframes.iter()).enumerate() {
                assert_eq!(
                    ob, rb,
                    "[{label}/{fmt_name}] wire bytes mismatch at frame {idx}\n--- FRASM ---\n{}",
                    reversed.frasm
                );
                assert_eq!(
                    ot.saturating_sub(orig_t0),
                    rt.saturating_sub(re_t0),
                    "[{label}/{fmt_name}] timestamp delta mismatch at frame {idx}"
                );
            }
        }
        if first_frasm.is_empty() {
            first_frasm = reversed.frasm;
        }
    }
    first_frasm
}
