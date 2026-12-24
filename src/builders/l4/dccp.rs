//! Layer 4 wire builder for Datagram Congestion Control Protocol (DCCP, RFC 4340).
//!
//! Constructs deterministic RFC 4340 DCCP packets using the 16-byte extended sequence number
//! generic header (`X=1`) and type-specific option/acknowledgement subheaders for all ten packet
//! types (`Request` through `SyncAck`). Provides [`build_dccp_payload`] for standalone `dccp`
//! statements and [`build_dccp_l7_packet`] for encapsulating Layer 7 payloads in stateless
//! `DCCP-Data` (`Type=2`, `X=1`, `DataOffset=4`, `CCVal=0`, `CsCov=0`) carriers over IP protocol
//! number `33`, with RFC 4340 Section 9 partial checksum coverage support.

use alloc::format;
use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::{DccpSpec, DccpType};
use crate::error::CompilerError;
use crate::packet::l4_pseudo_checksum;

/// IPv4/IPv6 Next Header protocol number assigned to DCCP by IANA (`33`).
pub const DCCP_IP_PROTO: u8 = 33;

/// Default 48-bit DCCP sequence number when `seq` is omitted on a frame.
pub const DEFAULT_DCCP_SEQ: u64 = 1000;

/// Resolves the effective [`DccpType`] from explicit override or field presence.
fn resolve_dccp_type(spec: Option<&DccpSpec>) -> DccpType {
    let Some(spec) = spec else {
        return DccpType::Request;
    };
    if let Some(pkt_type) = spec.pkt_type {
        return pkt_type;
    }
    if spec.reset_code.is_some() {
        DccpType::Reset
    } else if spec.ack_num.is_some() && spec.service_code.is_some() {
        DccpType::Response
    } else if spec.ack_num.is_some() {
        DccpType::Ack
    } else {
        DccpType::Request
    }
}

/// Appends the 8-byte RFC 4340 `X=1` Acknowledgement Number subheader (`2B reserved + 6B AckNum`).
fn push_ack_subheader(out: &mut Vec<u8>, ack_num: u64) {
    let ack48 = ack_num & 0x0000_FFFF_FFFF_FFFF;
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&((ack48 >> 32) as u16).to_be_bytes());
    out.extend_from_slice(&(ack48 as u32).to_be_bytes());
}

/// Builds a standalone RFC 4340 DCCP packet (`IP protocol 33`) using extended sequence numbers (`X=1`).
///
/// Supports all ten DCCP packet types (`request`, `response`, `data`, `ack`, `dataack`,
/// `closereq`, `close`, `reset`, `sync`, `syncack`), `servicecode`, 48-bit `seq` and `acknum`,
/// `ccval`, `cscov`, `resetcode`, `badchecksum`, and arbitrary payload bytes.
///
/// # Errors
///
/// Returns [`CompilerError`] if the combined DCCP header and payload exceeds the 65,535-byte
/// L4 transport limit or if `DataOffset` overflows an 8-bit 32-bit word count.
pub fn build_dccp_payload(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    bad_checksum: bool,
    spec: Option<&DccpSpec>,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let pkt_type = resolve_dccp_type(spec);
    let ccval = spec.and_then(|dccp| dccp.ccval).unwrap_or(0) & 0x0F;
    let cscov = spec.and_then(|dccp| dccp.cscov).unwrap_or(0) & 0x0F;
    let seq = spec.and_then(|dccp| dccp.seq).unwrap_or(DEFAULT_DCCP_SEQ) & 0x0000_FFFF_FFFF_FFFF;
    let ack_num = spec.and_then(|dccp| dccp.ack_num).unwrap_or(0);
    let service_code = spec.and_then(|dccp| dccp.service_code).unwrap_or(0);
    let reset_code = spec.and_then(|dccp| dccp.reset_code).unwrap_or(0);

    let mut extra = Vec::with_capacity(12);
    match pkt_type {
        DccpType::Request => {
            extra.extend_from_slice(&service_code.to_be_bytes());
        }
        DccpType::Response => {
            push_ack_subheader(&mut extra, ack_num);
            extra.extend_from_slice(&service_code.to_be_bytes());
        }
        DccpType::Data => {}
        DccpType::Ack
        | DccpType::DataAck
        | DccpType::CloseReq
        | DccpType::Close
        | DccpType::Sync
        | DccpType::SyncAck => {
            push_ack_subheader(&mut extra, ack_num);
        }
        DccpType::Reset => {
            push_ack_subheader(&mut extra, ack_num);
            extra.extend_from_slice(&[reset_code, 0, 0, 0]);
        }
    }

    let hdr_len = 16 + extra.len();
    let data_off_words = u8::try_from(hdr_len / 4).map_err(|_| {
        CompilerError::BackendError(format!(
            "DCCP header length {hdr_len} exceeds 8-bit word count"
        ))
    })?;
    let total_len = hdr_len + payload.len();
    if total_len > usize::from(u16::MAX) {
        return Err(CompilerError::BackendError(format!(
            "DCCP packet length ({total_len} bytes) exceeds 65535-byte limit"
        )));
    }

    let mut packet = Vec::with_capacity(total_len);
    packet.extend_from_slice(&src_port.to_be_bytes());
    packet.extend_from_slice(&dst_port.to_be_bytes());
    packet.push(data_off_words);
    packet.push((ccval << 4) | cscov);
    packet.extend_from_slice(&[0, 0]);
    packet.push(((pkt_type.code() & 0x0F) << 1) | 0x01);
    packet.push(0);
    packet.extend_from_slice(&((seq >> 32) as u16).to_be_bytes());
    packet.extend_from_slice(&(seq as u32).to_be_bytes());
    packet.extend_from_slice(&extra);
    packet.extend_from_slice(payload);

    // RFC 4340 Section 9.2: CsCov == 0 covers the entire DCCP packet; otherwise
    // (Data Offset + CsCov - 1) 32-bit words, clamped to packet length.
    let cov_len = if cscov == 0 {
        packet.len()
    } else {
        packet
            .len()
            .min((usize::from(data_off_words) + usize::from(cscov) - 1) * 4)
    };
    let raw_sum = l4_pseudo_checksum(
        src_ip,
        dst_ip,
        DCCP_IP_PROTO,
        packet.len(),
        &[&packet[..cov_len]],
    );
    let checksum = if bad_checksum {
        raw_sum ^ 0xFFFF
    } else {
        raw_sum
    };
    packet[6..8].copy_from_slice(&checksum.to_be_bytes());
    Ok(packet)
}

/// Builds a stateless `DCCP-Data` L7 carrier packet (`Type=2`, `X=1`, `DataOffset=4`, `CCVal=0`, `CsCov=0`).
///
/// # Errors
///
/// Returns [`CompilerError`] if the encapsulated packet exceeds the 65,535-byte limit.
pub fn build_dccp_l7_packet(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    bad_checksum: bool,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    build_dccp_l7_packet_with_opts(
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        u64::from(seq),
        None,
        0,
        0,
        bad_checksum,
        payload,
    )
}

/// Builds a universal L7 DCCP carrier packet (`DCCP-Data` or `DCCP-DataAck` when `ack_num` is set)
/// honoring explicit 48-bit `seq`/`ack_num`, `ccval`, `cscov`, and `bad_checksum`.
///
/// # Errors
///
/// Returns [`CompilerError`] if the encapsulated packet exceeds the 65,535-byte limit.
#[expect(
    clippy::too_many_arguments,
    reason = "flat L7 DCCP encapsulation parameters"
)]
pub(crate) fn build_dccp_l7_packet_with_opts(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u64,
    ack_num: Option<u64>,
    ccval: u8,
    cscov: u8,
    bad_checksum: bool,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let pkt_type = if ack_num.is_some() {
        DccpType::DataAck
    } else {
        DccpType::Data
    };
    let spec = DccpSpec {
        pkt_type: Some(pkt_type),
        service_code: None,
        seq: Some(seq),
        ack_num,
        ccval: Some(ccval),
        cscov: Some(cscov),
        reset_code: None,
    };
    build_dccp_payload(
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        bad_checksum,
        Some(&spec),
        payload,
    )
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test assertions"
)]
mod tests {
    //! Unit tests for RFC 4340 DCCP wire synthesis, validation, L7 encapsulation, and reverse roundtrips.

    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::backend::compile_program;
    use crate::parser::parse_program;
    use crate::pcap::serialize_classic_pcap;
    use crate::reverse::reverse_pcap_bytes;

    /// Helper to compile a `.frasm` program into classic PCAP bytes.
    fn compile_to_pcap(src: &str) -> Vec<u8> {
        let prog = parse_program(src).expect("valid frasm program");
        let frames = compile_program(&prog).expect("compile frames");
        serialize_classic_pcap(&frames).expect("serialize pcap")
    }

    /// Verifies all 10 DCCP packet types, 48-bit sequence/ack fields, partial CsCov, and badchecksum.
    #[test]
    fn test_dccp_all_packet_types_and_checksum() {
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let expected_hdr_bytes = [20usize, 28, 16, 24, 24, 24, 24, 28, 24, 24];
        for code in 0..10u8 {
            let pt = DccpType::from_code(code).expect("valid dccp type");
            let spec = DccpSpec {
                pkt_type: Some(pt),
                service_code: Some(0x1122_3344),
                seq: Some(0x0001_0000_0000_002a),
                ack_num: Some(0x0002_0000_0000_0007),
                ccval: Some(5),
                cscov: Some(1),
                reset_code: Some(9),
            };
            let pkt =
                build_dccp_payload(src, dst, 12345, 80, false, Some(&spec), b"hello").unwrap();
            assert_eq!(
                usize::from(pkt[4]) * 4,
                expected_hdr_bytes[usize::from(code)]
            );
            assert_eq!(pkt[5], (5 << 4) | 1);
            assert_eq!((pkt[8] >> 1) & 0x0F, code);
            assert_eq!(pkt[8] & 0x01, 1);
            assert_eq!(&pkt[10..16], &0x0001_0000_0000_002au64.to_be_bytes()[2..8]);
            assert_eq!(&pkt[expected_hdr_bytes[usize::from(code)]..], b"hello");

            let bad = build_dccp_payload(src, dst, 12345, 80, true, Some(&spec), b"hello").unwrap();
            assert_ne!(&pkt[6..8], &bad[6..8]);
        }

        // IPv6 pseudo-header path
        let v6s = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let v6d = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
        let l7 = build_dccp_l7_packet(v6s, v6d, 12345, 53, 1000, false, b"dnswire").unwrap();
        assert_eq!(l7[4], 4);
        assert_eq!((l7[8] >> 1) & 0x0F, 2);
        assert_eq!(&l7[16..], b"dnswire");
    }

    /// Verifies standalone `dccp` and L7 `transport dccp` parsing, validation, compilation, and roundtrips.
    #[test]
    fn test_dccp_compile_validation_and_roundtrip() {
        let src = "\
host a { ip 10.0.0.1 }
host b { ip 10.0.0.2 }
compile {
    a -> b dccp
    a -> b dccp response servicecode 4242 acknum 500 seq 5000000000 ccval 3 cscov 1
    a -> b dccp reset acknum 77 resetcode 3
    a -> b dns transport dccp
    a -> b dns transport dccp seq 42
}";
        assert!(parse_program(src).is_ok());
        let pcap = compile_to_pcap(src);
        let reversed = reverse_pcap_bytes(&pcap).expect("reverse dccp");
        assert!(
            reversed.frasm.contains("dns"),
            "expected dns in:\n{}",
            reversed.frasm
        );
        assert!(
            reversed.frasm.contains("transport dccp"),
            "expected transport dccp in:\n{}",
            reversed.frasm
        );
        assert!(
            reversed.frasm.contains("seq 42"),
            "expected seq 42 in:\n{}",
            reversed.frasm
        );
        assert!(
            reversed.frasm.contains("seq 5000000000"),
            "expected 48-bit seq in:\n{}",
            reversed.frasm
        );
        assert!(
            reversed.frasm.contains("servicecode 4242"),
            "expected servicecode in:\n{}",
            reversed.frasm
        );
        assert!(
            reversed.frasm.contains("resetcode 3"),
            "expected resetcode in:\n{}",
            reversed.frasm
        );
        assert!(
            reversed.frasm.contains("ccval 3"),
            "expected ccval in:\n{}",
            reversed.frasm
        );
        assert!(
            reversed.frasm.contains("cscov 1"),
            "expected cscov in:\n{}",
            reversed.frasm
        );
        let _ = compile_to_pcap(&reversed.frasm);

        // Validation negative checks
        for bad in [
            "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncompile { a -> b dccp ccval 16 }",
            "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncompile { a -> b dccp cscov 16 }",
            "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncompile { a -> b dccp nochecksum }",
            "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncompile { a -> b dns transport dccp nochecksum }",
            "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncompile { a -> b dns transport dccp acknum 5 }",
        ] {
            assert!(
                parse_program(bad).is_err(),
                "expected validation failure for:\n{bad}"
            );
        }
    }
}
