//! DTN Bundle Protocol v7 (`bpv7`) wire payload builder.
//!
//! Standard: RFC 9171 (UDP `4556`, CBOR + CRC-16/X-25).

use crate::ast::Bpv7Spec;
use crate::builders::WireContext;
use crate::builders::carriers::crc16_x25;
use alloc::vec::Vec;

/// Encodes a CBOR major-type + unsigned argument header into `out`.
fn push_cbor_arg(out: &mut Vec<u8>, major: u8, val: u64) {
    let base = major << 5;
    if val < 24 {
        out.push(base | (val as u8));
    } else if val <= u64::from(u8::MAX) {
        out.push(base | 24);
        out.push(val as u8);
    } else if val <= u64::from(u16::MAX) {
        out.push(base | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u64::from(u32::MAX) {
        out.push(base | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(base | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

/// Encodes an RFC 9171 `ipn:node.svc` EID array into `out`.
fn push_ipn_eid(out: &mut Vec<u8>, node: u64, svc: u64) {
    out.push(0x82);
    out.push(0x02);
    out.push(0x82);
    push_cbor_arg(out, 0, node);
    push_cbor_arg(out, 0, svc);
}

/// Builds a `bpv7` wire payload from `spec` and `payload_bytes`.
pub fn build_bpv7_payload(
    _ctx: &WireContext<'_>,
    spec: &Bpv7Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let use_crc = spec.crctype.unwrap_or("crc16") != "none";
    let mut prim = Vec::with_capacity(36);
    prim.push(if use_crc { 0x89 } else { 0x88 });
    push_cbor_arg(&mut prim, 0, 7);
    push_cbor_arg(&mut prim, 0, u64::from(spec.bundleflags.unwrap_or(0)));
    push_cbor_arg(&mut prim, 0, u64::from(use_crc));
    push_ipn_eid(
        &mut prim,
        spec.dstnode.unwrap_or(1),
        spec.dstsvc.unwrap_or(1),
    );
    push_ipn_eid(
        &mut prim,
        spec.srcnode.unwrap_or(1),
        spec.srcsvc.unwrap_or(1),
    );
    push_ipn_eid(
        &mut prim,
        spec.reportnode.unwrap_or(1),
        spec.reportsvc.unwrap_or(1),
    );
    prim.push(0x82);
    push_cbor_arg(&mut prim, 0, spec.dtntime.unwrap_or(0));
    push_cbor_arg(&mut prim, 0, spec.seqno.unwrap_or(0));
    push_cbor_arg(&mut prim, 0, spec.lifetime.unwrap_or(60));
    if use_crc {
        let crc_pos = prim.len();
        prim.extend_from_slice(&[0x42, 0x00, 0x00]);
        let crc = crc16_x25(&prim).to_be_bytes();
        prim[crc_pos + 1] = crc[0];
        prim[crc_pos + 2] = crc[1];
    }

    let data: &[u8] = if let Some(h) = spec.hexdata.as_deref().filter(|b| !b.is_empty()) {
        h
    } else {
        spec.data.unwrap_or("test").as_bytes()
    };

    let mut pblk = Vec::with_capacity(12 + data.len());
    pblk.push(if use_crc { 0x86 } else { 0x85 });
    pblk.push(0x01); // payload block type
    pblk.push(0x01); // block number
    pblk.push(0x00); // block flags
    push_cbor_arg(&mut pblk, 0, u64::from(use_crc));
    push_cbor_arg(&mut pblk, 2, data.len() as u64);
    pblk.extend_from_slice(data);
    if use_crc {
        let crc_pos = pblk.len();
        pblk.extend_from_slice(&[0x42, 0x00, 0x00]);
        let crc = crc16_x25(&pblk).to_be_bytes();
        pblk[crc_pos + 1] = crc[0];
        pblk[crc_pos + 2] = crc[1];
    }

    let mut out = Vec::with_capacity(2 + prim.len() + pblk.len() + payload_bytes.len());
    out.push(0x9F);
    out.extend_from_slice(&prim);
    out.extend_from_slice(&pblk);
    out.push(0xFF);
    out.extend_from_slice(payload_bytes);
    out
}
