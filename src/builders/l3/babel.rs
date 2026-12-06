//! Babel Routing Protocol (RFC 8966) Layer 3 wire builder.
//!
//! Serializes a [`BabelSpec`] into an RFC 8966 Babel packet carried over UDP port `6696` with
//! default TTL/Hop Limit `1` toward multicast `ff02::1:6` (IPv6) or `224.0.0.111` (IPv4) unless a
//! unicast destination host is targeted. Encodes the 4-byte `[42, 2, body_len]` header followed by
//! typed `hello`, `ihu`, `update`, `routereq`, or `seqnoreq` TLVs.

use crate::ast::*;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Returns `(address_encoding, octets, max_prefix_bits)` for a Babel prefix [`IpAddr`].
fn encode_babel_addr(ip: IpAddr) -> (u8, Vec<u8>, u8) {
    match ip {
        IpAddr::V4(v4) => (1, v4.octets().to_vec(), 32),
        IpAddr::V6(v6) => (2, v6.octets().to_vec(), 128),
    }
}

/// Builds an RFC 8966 Babel PDU payload over UDP port `6696` and returns `(bytes, target_ip, 6696)`.
pub fn build_babel_payload(
    ctx: &WireContext,
    spec: &BabelSpec,
    payload: &[u8],
) -> (Vec<u8>, IpAddr, u16) {
    let msg = spec.msg_type.unwrap_or("hello");
    let seqno = spec.seq_no.unwrap_or(1);
    let interval = spec.interval.unwrap_or(400);
    let metric = spec.metric.unwrap_or(96);

    let default_prefix = if ctx.src_ip.is_ipv6() {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0DB8, 0, 0, 0, 0, 0, 0))
    } else {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0))
    };
    let eff_prefix = spec.prefix.unwrap_or(default_prefix);
    let (ae, full_octets, max_bits) = encode_babel_addr(eff_prefix);
    let plen = spec
        .plen
        .unwrap_or(if max_bits == 128 { 64 } else { 24 })
        .min(max_bits);
    let pbytes_len = usize::from(plen).div_ceil(8);
    let pbytes = &full_octets[..pbytes_len];

    let mut tlvs = Vec::with_capacity(48);
    match msg {
        "ihu" => {
            if let Some(ip) = spec.prefix {
                let (ihu_ae, ihu_octets, _) = encode_babel_addr(ip);
                tlvs.push(5); // IHU TLV
                tlvs.push(6 + ihu_octets.len() as u8);
                tlvs.push(ihu_ae);
                tlvs.push(0); // Reserved
                tlvs.extend_from_slice(&metric.to_be_bytes());
                tlvs.extend_from_slice(&interval.to_be_bytes());
                tlvs.extend_from_slice(&ihu_octets);
            } else {
                tlvs.extend_from_slice(&[5, 6, 0, 0]);
                tlvs.extend_from_slice(&metric.to_be_bytes());
                tlvs.extend_from_slice(&interval.to_be_bytes());
            }
        }
        "update" => {
            // Router-Id TLV (type 7) preceding Update TLV (type 8)
            tlvs.extend_from_slice(&[7, 10, 0, 0, 0, 0, 0, 0, 10, 0, 0, 1]);
            tlvs.push(8); // Update TLV
            tlvs.push(10 + pbytes_len as u8);
            tlvs.push(ae);
            tlvs.push(0); // Flags
            tlvs.push(plen);
            tlvs.push(0); // Omitted
            tlvs.extend_from_slice(&interval.to_be_bytes());
            tlvs.extend_from_slice(&seqno.to_be_bytes());
            tlvs.extend_from_slice(&metric.to_be_bytes());
            tlvs.extend_from_slice(pbytes);
        }
        "routereq" => {
            tlvs.push(9); // Route Request TLV
            if spec.prefix.is_some() || spec.plen.is_some() {
                tlvs.push(2 + pbytes_len as u8);
                tlvs.push(ae);
                tlvs.push(plen);
                tlvs.extend_from_slice(pbytes);
            } else {
                tlvs.extend_from_slice(&[2, 0, 0]);
            }
        }
        "seqnoreq" => {
            tlvs.push(10); // Seqno Request TLV: 14 + pbytes_len
            tlvs.push(14 + pbytes_len as u8);
            tlvs.push(ae);
            tlvs.push(plen);
            tlvs.extend_from_slice(&seqno.to_be_bytes());
            tlvs.push(127); // Hop Count
            tlvs.push(0); // Reserved
            tlvs.extend_from_slice(&[0, 0, 0, 0, 10, 0, 0, 1]); // Router-Id
            tlvs.extend_from_slice(pbytes);
        }
        _ => {
            // Hello TLV (type 4, len 6)
            tlvs.extend_from_slice(&[4, 6, 0, 0]);
            tlvs.extend_from_slice(&seqno.to_be_bytes());
            tlvs.extend_from_slice(&interval.to_be_bytes());
        }
    }

    let mut out = Vec::with_capacity(4 + tlvs.len() + payload.len());
    out.push(42); // Babel Magic
    out.push(2); // Babel Version 2
    out.extend_from_slice(&(tlvs.len() as u16).to_be_bytes());
    out.extend_from_slice(&tlvs);
    if !payload.is_empty() {
        out.extend_from_slice(payload);
    }

    let target_ip = if ctx.src_ip.is_ipv6() {
        IpAddr::V6(Ipv6Addr::new(0xFF02, 0, 0, 0, 0, 0, 1, 6))
    } else {
        IpAddr::V4(Ipv4Addr::new(224, 0, 0, 111))
    };

    (out, target_ip, 6696)
}
