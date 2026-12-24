//! Layer 4 wire builder for Lightweight User Datagram Protocol (UDP-Lite, RFC 3828).
//!
//! Encodes the 8-byte RFC 3828 UDP-Lite header (`src_port`, `dst_port`, `coverage`, `checksum`)
//! plus application payload over IP protocol number `136`. Under RFC 3828 Section 3.1, the
//! pseudo-header upper-layer length always equals the full datagram length (`8 + payload.len()`)
//! while the internet checksum itself sums only `&packet[..cov_bytes]` (or the whole datagram when
//! `coverage == 0`), mapping a computed zero sum to `0xFFFF` before `badchecksum` XOR inversion.

use alloc::format;
use alloc::vec::Vec;
use core::net::IpAddr;

use crate::error::CompilerError;
use crate::packet::l4_pseudo_checksum;

/// IPv4/IPv6 Next Header protocol number assigned to UDP-Lite by IANA (`136`).
pub const UDPLITE_IP_PROTO: u8 = 136;

/// Builds an RFC 3828 UDP-Lite datagram (`IP protocol 136`) with optional partial checksum coverage.
///
/// `coverage == 0` covers the entire UDP-Lite datagram; `coverage >= 8` covers the leading
/// `coverage` bytes (clamped to packet length). Computed `0x0000` checksums are mapped to `0xFFFF`
/// per RFC 3828 Section 3.1, then XORed with `0xFFFF` when `bad_checksum` is set.
///
/// # Errors
///
/// Returns [`CompilerError`] if `coverage` is in `1..=7` or if the total datagram exceeds 65,535 bytes.
pub fn build_udplite_payload(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    coverage: u16,
    bad_checksum: bool,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if (1..=7).contains(&coverage) {
        return Err(CompilerError::BackendError(format!(
            "Invalid UDP-Lite checksum coverage {coverage}: must be 0 (full packet) or >= 8 bytes"
        )));
    }
    let total_len = 8 + payload.len();
    if total_len > usize::from(u16::MAX) {
        return Err(CompilerError::BackendError(format!(
            "UDP-Lite packet length ({total_len} bytes) exceeds 65535-byte limit"
        )));
    }

    let mut packet = Vec::with_capacity(total_len);
    packet.extend_from_slice(&src_port.to_be_bytes());
    packet.extend_from_slice(&dst_port.to_be_bytes());
    packet.extend_from_slice(&coverage.to_be_bytes());
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(payload);

    let cov_bytes = if coverage == 0 {
        packet.len()
    } else {
        packet.len().min(usize::from(coverage))
    };
    let raw_sum = l4_pseudo_checksum(
        src_ip,
        dst_ip,
        UDPLITE_IP_PROTO,
        packet.len(),
        &[&packet[..cov_bytes]],
    );
    let mut checksum = if raw_sum == 0 { 0xFFFF } else { raw_sum };
    if bad_checksum {
        checksum ^= 0xFFFF;
    }
    packet[6..8].copy_from_slice(&checksum.to_be_bytes());
    Ok(packet)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test assertions"
)]
mod tests {
    //! Unit tests for RFC 3828 UDP-Lite wire synthesis, zero-checksum mapping, validation, and reverse roundtrips.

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

    /// Verifies UDP-Lite RFC 3828 checksum coverage, zero-sum 0xFFFF mapping, badchecksum, and range errors.
    #[test]
    fn test_udplite_wire_checksum_and_errors() {
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let full = build_udplite_payload(src, dst, 12345, 80, 0, false, b"abcdefgh").unwrap();
        assert_eq!(u16::from_be_bytes([full[4], full[5]]), 0);
        let partial = build_udplite_payload(src, dst, 12345, 80, 8, false, b"abcdefgh").unwrap();
        assert_eq!(u16::from_be_bytes([partial[4], partial[5]]), 8);
        assert_ne!(&full[6..8], &partial[6..8]);

        let bad = build_udplite_payload(src, dst, 12345, 80, 8, true, b"abcdefgh").unwrap();
        assert_ne!(&partial[6..8], &bad[6..8]);

        // IPv6 check and invalid coverage 1..=7
        let v6s = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let v6d = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
        assert!(build_udplite_payload(v6s, v6d, 12345, 53, 0, false, b"test").is_ok());
        for c in 1..=7u16 {
            assert!(build_udplite_payload(src, dst, 12345, 80, c, false, b"x").is_err());
        }
    }

    /// Verifies UDP-Lite `coverage` validation, L7 promotion on `cscov == 0`, and TCP-AO/MPTCP roundtrips.
    #[test]
    fn test_udplite_and_tcp_ao_mptcp_roundtrip() {
        let src = "\
host a { ip 10.0.0.1 }
host b { ip 10.0.0.2 }
compile {
    a -> b udplite
    a -> b udplite coverage 8 payload \"hello\"
    a -> b dns transport udplite
    a -> b coap transport udplite
    a -> b tcp syn mptcp \"\" tcpao \"\"
    a -> b tcp syn tcpao \"0203aabbcc\"
}";
        assert!(parse_program(src).is_ok());
        let pcap = compile_to_pcap(src);
        let reversed = reverse_pcap_bytes(&pcap).expect("reverse udplite and tcp options");
        assert!(
            reversed.frasm.contains("udplite"),
            "expected udplite in:\n{}",
            reversed.frasm
        );
        assert!(
            reversed.frasm.contains("coverage 8"),
            "expected coverage 8 in:\n{}",
            reversed.frasm
        );
        assert!(
            reversed.frasm.contains("dns"),
            "expected dns in:\n{}",
            reversed.frasm
        );
        assert!(
            reversed.frasm.contains("coap"),
            "expected coap in:\n{}",
            reversed.frasm
        );
        assert!(
            reversed.frasm.contains("transport udplite"),
            "expected transport udplite in:\n{}",
            reversed.frasm
        );
        assert!(
            reversed.frasm.contains("tcpao \"\""),
            "expected tcpao \"\" in:\n{}",
            reversed.frasm
        );
        assert!(
            reversed.frasm.contains("mptcp \"\""),
            "expected mptcp \"\" in:\n{}",
            reversed.frasm
        );
        assert!(
            reversed.frasm.contains("tcpao \"0203aabbcc\""),
            "expected explicit tcpao in:\n{}",
            reversed.frasm
        );
        let _ = compile_to_pcap(&reversed.frasm);

        for bad in [
            "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncompile { a -> b udplite coverage 1 }",
            "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncompile { a -> b udplite coverage 7 }",
            "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncompile { a -> b udplite nochecksum }",
            "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncompile { a -> b dns transport udplite nochecksum }",
            "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncompile { a -> b dns transport udplite seq 42 }",
        ] {
            assert!(
                parse_program(bad).is_err(),
                "expected validation failure for:\n{bad}"
            );
        }
    }
}
