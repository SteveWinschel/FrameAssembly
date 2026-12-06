//! Enhanced Interior Gateway Routing Protocol (RFC 7868) Layer 3 wire builder.
//!
//! Serializes an [`EigrpSpec`] into an RFC 7868 EIGRP packet encapsulated directly over IPv4 or
//! IPv6 using IP protocol `88` (`TTL = 2`, multicast `224.0.0.10` / `ff02::a` by default).
//! Encodes the 20-byte EIGRP common header (`version = 2`, `opcode`, RFC 1071 checksum, `flags`,
//! `seq`, `acknum`, `vrid`, and 16-bit `asnum`), appends the Parameters TLV `0x0001` (`k1`,
//! `holdtime`) when appropriate, and computes the payload-only Internet checksum.

use crate::ast::*;
use crate::builders::WireContext;
use crate::packet::internet_checksum;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Builds an RFC 7868 EIGRP PDU payload over IP protocol `88` and returns `(bytes, target_ip, 88)`.
pub fn build_eigrp_payload(
    ctx: &WireContext,
    spec: &EigrpSpec,
    payload: &[u8],
) -> (Vec<u8>, IpAddr, u8) {
    let msg = spec.msg_type.unwrap_or("hello");
    let opcode = match msg {
        "update" => 1_u8,
        "query" => 3_u8,
        "reply" => 4_u8,
        _ => 5_u8, // Hello and ACK share opcode 5
    };
    let seq = spec.seq.unwrap_or(match msg {
        "update" | "query" | "reply" => 1,
        _ => 0,
    });
    let ack = spec.ack_num.unwrap_or(if msg == "ack" { 1 } else { 0 });
    let as_num = (spec.as_num.unwrap_or(100) & 0xFFFF) as u16;

    let mut out = Vec::with_capacity(36 + payload.len());
    out.push(2); // EIGRP Version 2
    out.push(opcode);
    out.extend_from_slice(&0_u16.to_be_bytes()); // Checksum placeholder
    out.extend_from_slice(&0_u32.to_be_bytes()); // Flags
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&ack.to_be_bytes());
    out.extend_from_slice(&0_u16.to_be_bytes()); // Virtual Router ID
    out.extend_from_slice(&as_num.to_be_bytes());

    let emit_param_tlv = msg != "ack" || spec.k1.is_some() || spec.hold_time.is_some();
    if emit_param_tlv {
        let k1 = spec.k1.unwrap_or(1);
        let hold_time = spec.hold_time.unwrap_or(15);
        out.extend_from_slice(&0x0001_u16.to_be_bytes()); // Parameters TLV
        out.extend_from_slice(&0x000C_u16.to_be_bytes()); // TLV length 12
        out.extend_from_slice(&[k1, 0, 1, 0, 0, 0]);
        out.extend_from_slice(&hold_time.to_be_bytes());
    }

    if !payload.is_empty() {
        out.extend_from_slice(payload);
    }

    let mut csum = internet_checksum(&[&out]);
    if ctx.l4.bad_checksum {
        csum ^= 0x0001;
    }
    let csum_bytes = csum.to_be_bytes();
    out[2] = csum_bytes[0];
    out[3] = csum_bytes[1];

    let target_ip = if ctx.src_ip.is_ipv6() {
        IpAddr::V6(Ipv6Addr::new(0xFF02, 0, 0, 0, 0, 0, 0, 0x000A))
    } else {
        IpAddr::V4(Ipv4Addr::new(224, 0, 0, 10))
    };

    (out, target_ip, 88)
}
