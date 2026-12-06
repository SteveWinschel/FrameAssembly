//! Parallel Redundancy Protocol (PRP, IEC 62439-3 Chapter 4) Supervision wire frame builder.
//!
//! Synthesizes IEC 62439-3 Clause 4 Parallel Redundancy Protocol (`prp`) Supervision frames over
//! Ethernet II (`EtherType = 0x88FB`) addressed by default to the IEC PRP Supervision multicast
//! MAC `01:15:4E:00:01:00`. Encodes the 16-bit `Path`/`Version` word (`0x0001`), 16-bit
//! Supervision `SeqNr`, Supervision TLV 1 (`20` Duplicate Discard default or `21` Duplicate
//! Accept) carrying the 6-byte `macaddress`, and the 2-byte End-of-TLVs marker (`0x0000`).
//!
//! Canonical `.frasm` syntax:
//! `a -> b prp [duplicateaccept|duplicatediscard] [seqnum <u16>] [macaddress <mac>]`

use crate::ast::*;
use crate::builders::WireContext;
use crate::error::CompilerError;
use crate::packet::build_ethernet_and_l2;
use alloc::vec::Vec;

/// Builds an IEC 62439-3 PRP Supervision frame payload (excluding Ethernet II header).
pub fn build_prp_payload(ctx: &WireContext, spec: &PrpSpec, payload: &[u8]) -> Vec<u8> {
    let seq_num = spec.seq_num.unwrap_or(1);
    let tlv_type: u8 = if spec.duplicate_accept { 21 } else { 20 };
    let mac = spec.mac_address.unwrap_or(ctx.src_mac);

    let mut out = Vec::with_capacity(14 + payload.len());
    out.extend_from_slice(&0x0001_u16.to_be_bytes());
    out.extend_from_slice(&seq_num.to_be_bytes());
    out.push(tlv_type);
    out.push(6);
    out.extend_from_slice(&mac);
    out.extend_from_slice(&[0x00, 0x00]);
    if !payload.is_empty() {
        out.extend_from_slice(payload);
    }
    out
}

/// Builds a complete IEEE 802.3 Ethernet II PRP Supervision frame (`EtherType = 0x88FB`).
///
/// # Errors
/// Returns `CompilerError::BackendError` if L2 framing encounters invalid context constraints.
pub fn build_prp_frame(
    ctx: &WireContext,
    spec: &PrpSpec,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let pdu = build_prp_payload(ctx, spec, payload);
    let dst_mac = ctx
        .l2
        .dst_mac
        .unwrap_or([0x01, 0x15, 0x4E, 0x00, 0x01, 0x00]);
    Ok(build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x88FB,
        &pdu,
    ))
}
