//! Shared Layer 2 through Layer 7 frame inspection and terminal packet ladder formatting.
//!
//! This module serves as the single source of truth for dissecting raw compiled or captured
//! Ethernet frames into human-readable endpoint arrows, protocol labels, and summary strings
//! across both the native CLI (`frameassembly show`) and WebAssembly preview targets. It
//! peels IEEE 802.1Q/802.1ad VLAN tags, RFC 3032 multi-label MPLS stacks, optional RFC 4448
//! Ethernet pseudowire control words, IEEE 802.3 LLC/SNAP frames (CDP, IS-IS, STP, RFC 1042),
//! industrial and metro EtherTypes (PPPoE, MACsec, PFC, NSH, PROFINET, GOOSE, SV, EtherCAT),
//! IPv4 options (`IHL >= 20`), IPv6 extension headers (stopping cleanly at SRv6 Routing Type
//! `4`), L3/L4 tunnels (IP-in-IP, GRE/ERSPAN, RSVP, L2TPv3, SCTP chunks & PPIDs), and
//! L7 port/payload disambiguation across all 1,175 native protocols.

mod l2_l3;
mod l7;
mod ports;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;

pub use self::l2_l3::{summarize_frame, summarize_frame_with_linktype, summarize_l4};
pub use self::ports::port_to_l7_name;

/// Dissected human-readable summary components extracted from a raw Ethernet frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameSummary {
    /// Formatted `source -> destination` endpoint string (IPs for L3+, MACs for pure L2).
    pub endpoints: String,
    /// Uppercase display protocol label (e.g., `TCP`, `HTTP2`, `ARP`, `STP`).
    pub protocol: String,
    /// Concise detail string including peeled L2/L3 shim tags, ports, flags, or control codes.
    pub summary: String,
}

/// Dissects a raw Ethernet frame into a structured [`FrameSummary`].
pub fn inspect_frame(data: &[u8]) -> FrameSummary {
    let (endpoints, protocol, summary) = summarize_frame(data);
    FrameSummary {
        endpoints,
        protocol,
        summary,
    }
}

/// Dissects a raw frame with explicit `linktype` (`LINKTYPE_ETHERNET` or `LINKTYPE_LINUX_SLL2`).
pub fn inspect_frame_with_linktype(data: &[u8], linktype: u32) -> FrameSummary {
    let (endpoints, protocol, summary) = summarize_frame_with_linktype(data, linktype);
    FrameSummary {
        endpoints,
        protocol,
        summary,
    }
}

/// Strips ECMA-48 escape sequences (`CSI`, `OSC`, `DCS`, `SOS`, `PM`, `APC`, and 2-byte `ESC`
/// sequences in both 7-bit `ESC` and 8-bit `C1` forms), replaces any remaining C0/DEL/C1 control
/// characters (`\x00`..`\x1F`, `\x7F`, `U+0080`..`U+009F`) with spaces, and caps display length
/// at `max_chars` characters to prevent terminal ANSI escape injection.
pub fn sanitize_display_text(input: &str, max_chars: usize) -> String {
    let mut sanitized = String::with_capacity(input.len().min(max_chars));
    let mut chars = input.chars().peekable();
    let mut emitted = 0usize;
    let mut truncated = false;

    while let Some(ch) = chars.next() {
        if ch == '\x1B' {
            match chars.peek().copied() {
                // 7-bit CSI: ESC [ params intermediates final(@..=~)
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                // 7-bit OSC / DCS / SOS / PM / APC: terminated by BEL (OSC), ESC \, or C1 ST (U+009C)
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let kind = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\u{009C}' || (kind == Some(']') && next == '\x07') {
                            break;
                        }
                        if next == '\x1B' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                // Other 2-byte or nF escape sequences
                Some(next) if ('\x20'..='\x7E').contains(&next) => {
                    let _ = chars.next();
                    if ('\x20'..='\x2F').contains(&next) {
                        for cont in chars.by_ref() {
                            if ('\x30'..='\x7E').contains(&cont) {
                                break;
                            }
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        // 8-bit C1 CSI (U+009B)
        if ch == '\u{009B}' {
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
            continue;
        }
        // 8-bit C1 DCS (U+0090), SOS (U+0098), OSC (U+009D), PM (U+009E), APC (U+009F)
        if matches!(
            ch,
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}'
        ) {
            while let Some(next) = chars.next() {
                if next == '\u{009C}' || (ch == '\u{009D}' && next == '\x07') {
                    break;
                }
                if next == '\x1B' && chars.peek() == Some(&'\\') {
                    let _ = chars.next();
                    break;
                }
            }
            continue;
        }
        if emitted >= max_chars {
            truncated = true;
            break;
        }
        if ch.is_control() {
            sanitized.push(' ');
        } else {
            sanitized.push(ch);
        }
        emitted += 1;
    }
    if truncated {
        sanitized.push_str("...");
    }
    sanitized
}

/// Formats a single aligned row for the `frameassembly show` packet ladder table.
pub fn format_show_row(
    idx: usize,
    timestamp_ns: u64,
    base_ts: u64,
    data: &[u8],
    ast_proto_label: Option<&str>,
) -> String {
    format_show_row_with_linktype(
        idx,
        timestamp_ns,
        base_ts,
        data,
        crate::pcap::LINKTYPE_ETHERNET,
        ast_proto_label,
    )
}

/// Formats a single aligned row with explicit `linktype` (`LINKTYPE_ETHERNET` or `LINKTYPE_LINUX_SLL2`).
pub fn format_show_row_with_linktype(
    idx: usize,
    timestamp_ns: u64,
    base_ts: u64,
    data: &[u8],
    linktype: u32,
    ast_proto_label: Option<&str>,
) -> String {
    let time_ms = timestamp_ns.saturating_sub(base_ts) as f64 / 1_000_000.0;
    let (endpoints, detected_proto, summary) = summarize_frame_with_linktype(data, linktype);
    let proto = ast_proto_label.unwrap_or(&detected_proto);
    let clean_summary = sanitize_display_text(&summary, 240);
    format!(
        "{:<5}  {:<12.3}  {:<45}  {:<10}  {:<5}  {}",
        idx + 1,
        time_ms,
        endpoints,
        proto,
        data.len(),
        clean_summary
    )
}

/// Writes the aligned packet-ladder header and separator line to `writer`.
///
/// # Errors
/// Returns an [`std::io::Error`] if writing to `writer` fails.
pub fn write_packet_ladder_header(writer: &mut impl std::io::Write) -> std::io::Result<()> {
    writeln!(
        writer,
        "{:<5}  {:<12}  {:<45}  {:<10}  {:<5}  Summary",
        "#", "Time (ms)", "Source -> Destination", "Protocol", "Bytes"
    )?;
    writeln!(writer, "{}", "-".repeat(118))
}

/// Streams a `.pcap` or `.pcapng` capture file directly to `writer` row-by-row with zero total
/// frame or file-size cap and `O(1)` memory. Exits cleanly (`Ok`) on [`std::io::ErrorKind::BrokenPipe`].
///
/// # Errors
/// Returns an error string if the capture cannot be opened/parsed or a non-`BrokenPipe` write fails.
pub fn stream_show_capture_file(
    path: &std::path::Path,
    writer: &mut impl std::io::Write,
) -> Result<(u64, Vec<String>), String> {
    let file = std::fs::File::open(path)
        .map_err(|err| format!("Failed to open capture file '{}': {err}", path.display()))?;
    let mut capture_reader = crate::reverse::container::CaptureStreamReader::new(file)?;
    if let Err(err) = write_packet_ladder_header(writer) {
        if err.kind() == std::io::ErrorKind::BrokenPipe {
            return Ok((0, capture_reader.finalize_warnings()));
        }
        return Err(format!("Failed writing packet ladder header: {err}"));
    }
    let mut base_ts: Option<u64> = None;
    let mut count = 0u64;
    while let Some(frame) = capture_reader.next_frame()? {
        let base = *base_ts.get_or_insert(frame.timestamp_ns);
        let row = format_show_row_with_linktype(
            count as usize,
            frame.timestamp_ns,
            base,
            &frame.eth_bytes,
            frame.linktype,
            None,
        );
        if let Err(err) = writeln!(writer, "{row}") {
            if err.kind() == std::io::ErrorKind::BrokenPipe {
                return Ok((count, capture_reader.finalize_warnings()));
            }
            return Err(format!("Failed writing packet ladder row: {err}"));
        }
        count += 1;
    }
    if let Err(err) = writer.flush()
        && err.kind() != std::io::ErrorKind::BrokenPipe
    {
        return Err(format!("Failed flushing packet ladder output: {err}"));
    }
    Ok((count, capture_reader.finalize_warnings()))
}

/// Formats a complete relative-timestamp packet ladder table for `frameassembly show`.
pub fn format_packet_ladder(frames: &[(Vec<u8>, u64)], ast_protocols: &[Protocol]) -> String {
    let mut table = String::new();
    let _ = writeln!(
        table,
        "{:<5}  {:<12}  {:<45}  {:<10}  {:<5}  Summary",
        "#", "Time (ms)", "Source -> Destination", "Protocol", "Bytes"
    );
    let _ = writeln!(table, "{}", "-".repeat(118));
    let base_ts = frames
        .first()
        .map(|(_, timestamp_ns)| *timestamp_ns)
        .unwrap_or(0);
    for (idx, (data, timestamp_ns)) in frames.iter().enumerate() {
        let ast_label = ast_protocols.get(idx).map(|proto| proto.display_label());
        let row = format_show_row(idx, *timestamp_ns, base_ts, data, ast_label);
        let _ = writeln!(table, "{row}");
    }
    table
}

/// Formats a complete relative-timestamp packet ladder table honoring per-frame `linktype`s.
pub fn format_packet_ladder_with_linktypes(
    frames: &[(Vec<u8>, u64, u32)],
    ast_protocols: &[Protocol],
) -> String {
    let mut table = String::new();
    let _ = writeln!(
        table,
        "{:<5}  {:<12}  {:<45}  {:<10}  {:<5}  Summary",
        "#", "Time (ms)", "Source -> Destination", "Protocol", "Bytes"
    );
    let _ = writeln!(table, "{}", "-".repeat(118));
    let base_ts = frames
        .first()
        .map(|(_, timestamp_ns, _)| *timestamp_ns)
        .unwrap_or(0);
    for (idx, (data, timestamp_ns, linktype)) in frames.iter().enumerate() {
        let ast_label = ast_protocols.get(idx).map(|proto| proto.display_label());
        let row =
            format_show_row_with_linktype(idx, *timestamp_ns, base_ts, data, *linktype, ast_label);
        let _ = writeln!(table, "{row}");
    }
    table
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test assertions"
)]
mod tests {
    use super::*;

    /// Builds a raw Ethernet II / IEEE 802.3 frame for unit tests.
    fn build_eth_frame(
        dst: [u8; 6],
        src: [u8; 6],
        ethertype_or_len: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&ethertype_or_len.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    /// Builds a minimal 20-byte TCP segment carrying `payload`.
    fn build_tcp_segment(sport: u16, dport: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut seg = vec![0u8; 20 + payload.len()];
        seg[0..2].copy_from_slice(&sport.to_be_bytes());
        seg[2..4].copy_from_slice(&dport.to_be_bytes());
        seg[7] = 1;
        seg[11] = 1;
        seg[12] = 0x50;
        seg[13] = flags;
        seg[14..16].copy_from_slice(&0xFFFFu16.to_be_bytes());
        seg[20..].copy_from_slice(payload);
        seg
    }

    /// Builds an 8-byte UDP datagram carrying `payload`.
    fn build_udp_datagram(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let total = u16::try_from(8 + payload.len()).unwrap_or(8);
        let mut dgram = vec![0u8; 8 + payload.len()];
        dgram[0..2].copy_from_slice(&sport.to_be_bytes());
        dgram[2..4].copy_from_slice(&dport.to_be_bytes());
        dgram[4..6].copy_from_slice(&total.to_be_bytes());
        dgram[8..].copy_from_slice(payload);
        dgram
    }

    #[test]
    fn test_port_to_l7_name_unified_ports() {
        assert_eq!(port_to_l7_name(6514, true), Some("SYSLOG"));
        assert_eq!(port_to_l7_name(2222, false), Some("ETHERNETIP"));
        assert_eq!(port_to_l7_name(44818, true), Some("ETHERNETIP"));
        assert_eq!(port_to_l7_name(6653, true), Some("OPENFLOW"));
    }

    #[test]
    fn test_port_to_l7_name_wave3a_protocols() {
        assert_eq!(port_to_l7_name(2222, true), Some("SSH"));
        assert_eq!(port_to_l7_name(323, true), Some("RPKIRTR"));
        assert_eq!(port_to_l7_name(646, true), Some("LDP"));
        assert_eq!(port_to_l7_name(646, false), Some("LDP"));
        assert_eq!(port_to_l7_name(1701, false), Some("L2TP"));
        assert_eq!(port_to_l7_name(1790, true), Some("BMP"));
        assert_eq!(port_to_l7_name(2152, false), Some("GTPU"));
        assert_eq!(port_to_l7_name(3222, false), Some("GLBP"));
        assert_eq!(port_to_l7_name(4341, false), Some("LISP"));
        assert_eq!(port_to_l7_name(34964, false), Some("PROFINET"));
        assert_eq!(port_to_l7_name(34980, false), Some("ETHERCAT"));

        assert_eq!(port_to_l7_name(135, true), Some("DCERPC"));
        assert_eq!(port_to_l7_name(137, false), Some("NBNS"));
        assert_eq!(port_to_l7_name(623, false), Some("IPMI"));
        assert_eq!(port_to_l7_name(830, true), Some("NETCONF"));
        assert_eq!(port_to_l7_name(862, false), Some("TWAMP"));
        assert_eq!(port_to_l7_name(1080, true), Some("SOCKS"));
        assert_eq!(port_to_l7_name(1153, true), Some("C1222"));
        assert_eq!(port_to_l7_name(1234, false), Some("BSAP"));
        assert_eq!(port_to_l7_name(1433, true), Some("MSSQL"));
        assert_eq!(port_to_l7_name(1521, true), Some("TNS"));
        assert_eq!(port_to_l7_name(1719, false), Some("H323"));
        assert_eq!(port_to_l7_name(1720, true), Some("H323"));
        assert_eq!(port_to_l7_name(2000, true), Some("SCCP"));
        assert_eq!(port_to_l7_name(2123, false), Some("GTPC"));
        assert_eq!(port_to_l7_name(2404, true), Some("IEC104"));
        assert_eq!(port_to_l7_name(2427, false), Some("MGCP"));
        assert_eq!(port_to_l7_name(3260, true), Some("ISCSI"));
        assert_eq!(port_to_l7_name(3389, true), Some("RDP"));
        assert_eq!(port_to_l7_name(3478, true), Some("TURN"));
        assert_eq!(port_to_l7_name(3478, false), Some("STUN"));
        assert_eq!(port_to_l7_name(3671, false), Some("KNXNETIP"));
        assert_eq!(port_to_l7_name(3702, false), Some("WSDISCOVERY"));
        assert_eq!(port_to_l7_name(3868, true), Some("DIAMETER"));
        assert_eq!(port_to_l7_name(4000, true), Some("ROCPLUS"));
        assert_eq!(port_to_l7_name(4420, true), Some("NVMETCP"));
        assert_eq!(port_to_l7_name(4712, true), Some("SYNCHROPHASOR"));
        assert_eq!(port_to_l7_name(4791, false), Some("ROCEV2"));
        assert_eq!(port_to_l7_name(5000, true), Some("MELSEC"));
        assert_eq!(port_to_l7_name(5005, false), Some("RTCP"));
        assert_eq!(port_to_l7_name(5094, false), Some("HARTIP"));
        assert_eq!(port_to_l7_name(5355, false), Some("LLMNR"));
        assert_eq!(port_to_l7_name(5900, true), Some("VNC"));
        assert_eq!(port_to_l7_name(6667, true), Some("IRC"));
        assert_eq!(port_to_l7_name(8805, false), Some("PFCP"));
        assert_eq!(port_to_l7_name(9092, true), Some("KAFKA"));
        assert_eq!(port_to_l7_name(9600, false), Some("FINS"));
        assert_eq!(port_to_l7_name(13400, true), Some("DOIP"));
        assert_eq!(port_to_l7_name(18245, true), Some("GESRTP"));
        assert_eq!(port_to_l7_name(27017, true), Some("MONGODB"));
        assert_eq!(port_to_l7_name(30490, false), Some("SOMEIP"));
    }

    #[test]
    fn test_summarize_l4_http2_preface_and_bad_ihl_guard() {
        let tcp_http2 = build_tcp_segment(49152, 443, 0x18, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        let (label, summary) = summarize_l4(6, &tcp_http2, "");
        assert_eq!(label, "HTTP2");
        assert!(summary.contains("49152 -> 443"));

        let mut bad_ihl_frame = vec![0u8; 34];
        bad_ihl_frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        bad_ihl_frame[14] = 0x42; // Version 4, IHL = 2 (8 bytes < 20)
        bad_ihl_frame[23] = 17;
        let (_ep, proto, desc) = summarize_frame(&bad_ihl_frame);
        assert_eq!(proto, "IPv4");
        assert!(desc.contains("Malformed IPv4 header"));
    }

    #[test]
    fn test_summarize_frame_multi_mpls_and_ipv6_frag() {
        let mut frame = vec![0u8; 14 + 8 + 40 + 8 + 8];
        frame[12..14].copy_from_slice(&0x8847u16.to_be_bytes());
        // Outer MPLS label 100 (BoS=0)
        frame[14..18].copy_from_slice(&((100u32 << 12) | 64).to_be_bytes());
        // Inner MPLS label 200 (BoS=1)
        frame[18..22].copy_from_slice(&((200u32 << 12) | (1 << 8) | 64).to_be_bytes());
        // IPv6 header (Next Header = 44 Fragment)
        let ip6 = &mut frame[22..];
        ip6[0] = 0x60;
        ip6[6] = 44;
        // Fragment header: Next = 17 (UDP), offset = 0, MF = 1
        ip6[40] = 17;
        ip6[42] = 0x00;
        ip6[43] = 0x01;
        // UDP header 5000 -> 53
        ip6[48..50].copy_from_slice(&5000u16.to_be_bytes());
        ip6[50..52].copy_from_slice(&53u16.to_be_bytes());
        ip6[52..54].copy_from_slice(&8u16.to_be_bytes());

        let (_ep, proto, summary) = summarize_frame(&frame);
        assert_eq!(proto, "DNS");
        assert!(summary.contains("MPLS=100"));
        assert!(summary.contains("MPLS=200"));
        assert!(summary.contains("FRAG(off=0)"));
    }

    #[test]
    fn test_summarize_frame_wave3a_l2_ethertypes_and_llc() {
        let src = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let dst = [0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCC];

        let pppoed = build_eth_frame(dst, src, 0x8863, &[0x11, 0x09, 0x00, 0x00, 0x00, 0x04]);
        let (_, p, s) = summarize_frame(&pppoed);
        assert_eq!(p, "PPPOE");
        assert!(s.contains("PADI"));

        let pppoes = build_eth_frame(
            dst,
            src,
            0x8864,
            &[0x11, 0x00, 0x00, 0x2A, 0x00, 0x04, 0x00, 0x21],
        );
        let (_, p, s) = summarize_frame(&pppoes);
        assert_eq!(p, "PPPOE");
        assert!(s.contains("0x002a"));

        let pn_dcp = build_eth_frame(dst, src, 0x8892, &[0xFE, 0xFE, 0x05, 0x00]);
        assert_eq!(summarize_frame(&pn_dcp).1, "PROFINET");
        assert!(summarize_frame(&pn_dcp).2.contains("DCP"));

        let ecat = build_eth_frame(dst, src, 0x88A4, &[0x10, 0x10, 0x07, 0x00]);
        assert_eq!(summarize_frame(&ecat).1, "ETHERCAT");

        let goose = build_eth_frame(dst, src, 0x88B8, &[0x00, 0x01, 0x00, 0x10]);
        assert_eq!(summarize_frame(&goose).1, "GOOSE");

        let sv = build_eth_frame(dst, src, 0x88BA, &[0x40, 0x00, 0x00, 0x10]);
        assert_eq!(summarize_frame(&sv).1, "SV");

        let macsec = build_eth_frame(dst, src, 0x88E5, &[0x08, 0x00, 0, 0, 0, 1]);
        assert_eq!(summarize_frame(&macsec).1, "MACSEC");

        let pfc = build_eth_frame(dst, src, 0x8808, &[0x01, 0x01, 0x00, 0xFF]);
        assert_eq!(summarize_frame(&pfc).1, "PFC");

        let nsh = build_eth_frame(
            dst,
            src,
            0x894F,
            &[0x02, 0x06, 0x00, 0x01, 0x00, 0x00, 0x2A, 0xFF],
        );
        let (_, p, s) = summarize_frame(&nsh);
        assert_eq!(p, "NSH");
        assert!(s.contains("spi=42 si=255"));

        // 802.3 CDP, IS-IS, STP, and padded RFC 1042 SNAP->DNS
        let cdp_llc = [
            0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00, 0x02, 180, 0, 0,
        ];
        let mut cdp = build_eth_frame(dst, src, cdp_llc.len() as u16, &cdp_llc);
        cdp.resize(60, 0);
        assert_eq!(summarize_frame(&cdp).1, "CDP");

        let isis_llc = [0xFE, 0xFE, 0x03, 0x83, 27, 1, 0, 18, 0, 0];
        let isis = build_eth_frame(dst, src, isis_llc.len() as u16, &isis_llc);
        let (_, p, s) = summarize_frame(&isis);
        assert_eq!(p, "ISIS");
        assert!(s.contains("L1 LSP"));

        let stp_llc = [0x42, 0x42, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00];
        let stp = build_eth_frame(dst, src, stp_llc.len() as u16, &stp_llc);
        assert_eq!(summarize_frame(&stp).1, "STP");

        let mut snap_payload = vec![0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00];
        let mut ipv4_udp = vec![0u8; 28];
        ipv4_udp[0] = 0x45;
        ipv4_udp[9] = 17;
        ipv4_udp[20..28].copy_from_slice(&build_udp_datagram(53530, 53, &[]));
        snap_payload.extend_from_slice(&ipv4_udp);
        let snap_len = snap_payload.len() as u16;
        snap_payload.extend_from_slice(&[0u8; 10]); // Ethernet padding beyond IEEE 802.3 length
        let snap = build_eth_frame(dst, src, snap_len, &snap_payload);
        let (_, p, s) = summarize_frame(&snap);
        assert_eq!(p, "DNS");
        assert!(s.contains("len=0"));

        // EoMPLS CW wrapping MACsec
        let mut eompls_payload = vec![0, 0, 0, 0];
        eompls_payload.extend_from_slice(&macsec);
        let mut mpls_eompls = vec![0u8; 4];
        mpls_eompls[..4].copy_from_slice(&((500u32 << 12) | (1 << 8) | 64).to_be_bytes());
        mpls_eompls.extend_from_slice(&eompls_payload);
        let frame_eompls = build_eth_frame(dst, src, 0x8847, &mpls_eompls);
        assert_eq!(summarize_frame(&frame_eompls).1, "MACSEC");
    }

    #[test]
    fn test_summarize_l3_srv6_and_ip_protocols() {
        let mut srv6_frame = vec![0u8; 14 + 40 + 24];
        srv6_frame[12..14].copy_from_slice(&0x86DDu16.to_be_bytes());
        srv6_frame[14] = 0x60;
        srv6_frame[20] = 43; // Routing Header
        srv6_frame[54] = 59; // No Next Header
        srv6_frame[55] = 2; // Hdr Ext Len = (2 + 1) * 8 = 24
        srv6_frame[56] = 4; // SRv6 Routing Type 4
        srv6_frame[57] = 1; // Segments Left
        assert_eq!(summarize_frame(&srv6_frame).1, "SRV6");

        let mut rt0_frame = vec![0u8; 14 + 40 + 8 + 8];
        rt0_frame[12..14].copy_from_slice(&0x86DDu16.to_be_bytes());
        rt0_frame[14] = 0x60;
        rt0_frame[20] = 43; // Routing Header Type 0 (not SRv6) should still skip to UDP
        rt0_frame[54] = 17;
        rt0_frame[62..70].copy_from_slice(&build_udp_datagram(10000, 53, &[]));
        assert_eq!(summarize_frame(&rt0_frame).1, "DNS");

        assert_eq!(summarize_l4(4, &[0x45; 20], "").0, "IPIP");
        assert_eq!(summarize_l4(41, &[0x60; 40], "").0, "IPIP");
        assert_eq!(summarize_l4(46, &[0x10, 1, 0, 0, 0, 0, 0, 8], "").0, "RSVP");
        assert_eq!(summarize_l4(47, &[0x30, 0x00, 0x88, 0xBE], "").0, "ERSPAN");
        assert_eq!(summarize_l4(47, &[0x00, 0x00, 0x22, 0xEB], "").0, "ERSPAN");
        assert_eq!(summarize_l4(47, &[0x20, 0x00, 0x88, 0xBE], "").0, "GRE");
        assert_eq!(summarize_l4(115, &[0, 0, 0, 1], "").0, "L2TP");
    }

    #[test]
    fn test_summarize_l4_sctp_ppid_and_l7_disambiguation() {
        let make_sctp_data = |sport: u16, dport: u16, ppid: u32| -> Vec<u8> {
            let mut packet = vec![0u8; 32];
            packet[0..2].copy_from_slice(&sport.to_be_bytes());
            packet[2..4].copy_from_slice(&dport.to_be_bytes());
            packet[14..16].copy_from_slice(&20u16.to_be_bytes());
            packet[24..28].copy_from_slice(&ppid.to_be_bytes());
            packet
        };
        assert_eq!(
            summarize_l4(132, &make_sctp_data(38412, 38412, 60), "").0,
            "NGAP"
        );
        assert_eq!(
            summarize_l4(132, &make_sctp_data(36412, 36412, 18), "").0,
            "S1AP"
        );
        assert_eq!(
            summarize_l4(132, &make_sctp_data(40000, 3868, 46), "").0,
            "DIAMETER"
        );
        let sctp_init = [0x96, 0x0C, 0x96, 0x0C, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 20];
        assert_eq!(summarize_l4(132, &sctp_init, "").0, "SCTP");

        // 830 NETCONF vs SSH
        assert_eq!(
            summarize_l4(
                6,
                &build_tcp_segment(50000, 830, 0x18, b"SSH-2.0-OpenSSH_9.6\r\n"),
                ""
            )
            .0,
            "SSH"
        );
        assert_eq!(
            summarize_l4(
                6,
                &build_tcp_segment(50000, 830, 0x18, b"<?xml version=\"1.0\"?><hello/>"),
                ""
            )
            .0,
            "NETCONF"
        );

        // 102 S7COMM vs S7COMMPLUS vs MMS
        assert_eq!(
            summarize_l4(
                6,
                &build_tcp_segment(50000, 102, 0x18, &[3, 0, 0, 10, 2, 0xF0, 0x80, 0x32]),
                ""
            )
            .0,
            "S7COMM"
        );
        assert_eq!(
            summarize_l4(
                6,
                &build_tcp_segment(50000, 102, 0x18, &[3, 0, 0, 10, 2, 0xF0, 0x80, 0x72]),
                ""
            )
            .0,
            "S7COMMPLUS"
        );
        assert_eq!(
            summarize_l4(
                6,
                &build_tcp_segment(
                    50000,
                    102,
                    0x18,
                    &[3, 0, 0, 12, 2, 0xF0, 0x80, 0x01, 0, 1, 0]
                ),
                ""
            )
            .0,
            "MMS"
        );

        // 80 / 443 NTLM, DoH, WebSocket, HTTP, TLS
        assert_eq!(
            summarize_l4(
                6,
                &build_tcp_segment(
                    50000,
                    80,
                    0x18,
                    b"GET / HTTP/1.1\r\nAuthorization: NTLM TlRMTV\r\n\r\n"
                ),
                ""
            )
            .0,
            "NTLM"
        );
        assert_eq!(
            summarize_l4(
                6,
                &build_tcp_segment(
                    50000,
                    80,
                    0x18,
                    b"POST /dns-query HTTP/1.1\r\nContent-Type: application/dns-message\r\n\r\n"
                ),
                ""
            )
            .0,
            "DOH"
        );
        assert_eq!(
            summarize_l4(
                6,
                &build_tcp_segment(50000, 80, 0x18, &[0x81, 0x82, 1, 2, 3, 4, b'h', b'i']),
                ""
            )
            .0,
            "WEBSOCKET"
        );
        assert_eq!(
            summarize_l4(
                6,
                &build_tcp_segment(
                    50000,
                    443,
                    0x18,
                    &[0x16, 0x03, 0x01, 0x00, 0x05, 1, 0, 0, 1, 0]
                ),
                ""
            )
            .0,
            "TLS"
        );

        // 3478 TURN vs STUN
        let mut stun = vec![0u8; 20];
        stun[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
        stun[4..8].copy_from_slice(&0x2112A442u32.to_be_bytes());
        assert_eq!(
            summarize_l4(17, &build_udp_datagram(50000, 3478, &stun), "").0,
            "STUN"
        );

        let mut turn = stun.clone();
        turn[0..2].copy_from_slice(&0x0003u16.to_be_bytes());
        assert_eq!(
            summarize_l4(17, &build_udp_datagram(50000, 3478, &turn), "").0,
            "TURN"
        );

        let turn_cd = [0x40, 0x00, 0x00, 0x02, 0xAA, 0xBB];
        assert_eq!(
            summarize_l4(17, &build_udp_datagram(50000, 3478, &turn_cd), "").0,
            "TURN"
        );

        // 4000 ROCPLUS vs TELNET
        assert_eq!(
            summarize_l4(
                6,
                &build_tcp_segment(
                    50000,
                    4000,
                    0x18,
                    &[1, 1, 2, 0, 17, 2, 0xAA, 0xBB, 0x12, 0x34]
                ),
                ""
            )
            .0,
            "ROCPLUS"
        );
        assert_eq!(
            summarize_l4(
                6,
                &build_tcp_segment(50000, 4000, 0x18, &[0xFF, 0xFD, 0x18]),
                ""
            )
            .0,
            "TELNET"
        );
        assert_eq!(
            summarize_l4(
                6,
                &build_tcp_segment(50000, 4000, 0x18, b"login: admin\r\n"),
                ""
            )
            .0,
            "TELNET"
        );
    }

    /// Verifies `sanitize_display_text` strips 7-bit and 8-bit ANSI CSI/OSC/DCS/APC escapes and C0/C1 controls.
    #[test]
    fn test_sanitize_display_text_strips_ansi_and_c1() {
        assert_eq!(
            sanitize_display_text("\x1b[2J\x1b]0;EvilTitle\x07example.com\x1b[0m", 64),
            "example.com"
        );
        assert_eq!(
            sanitize_display_text("\u{009b}31mred\u{009d}8;;https://bad\u{009c}safe", 64),
            "redsafe"
        );
        assert_eq!(
            sanitize_display_text("\x1bP1$rfoo\x1b\\bar\x1b_apc\u{009c}baz\x01\x7f!", 64),
            "barbaz  !"
        );
        assert_eq!(sanitize_display_text("abc\x1b[31m", 3), "abc");
        assert_eq!(sanitize_display_text("abcd\x1b[31m", 3), "abc...");
    }
}
