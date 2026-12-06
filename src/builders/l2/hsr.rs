//! High-availability Seamless Redundancy (HSR, IEC 62439-3 Chapter 5) wire frame builder.
//!
//! Synthesizes IEC 62439-3 Clause 5 High-availability Seamless Redundancy (`hsr`) Layer 2 frames
//! over Ethernet II (`EtherType = 0x892F`). Encodes the 6-byte HSR tag immediately after the
//! outer EtherType: 4-bit `Path` (`netid << 1 | lane`), 12-bit `LSDUsize` (`6 + payload.len()`),
//! 16-bit big-endian `SeqNr` (`seqnum`), and 16-bit encapsulated `innerethertype` (`0x88B5` local
//! experimental default), followed by the inner payload bytes.
//!
//! Canonical `.frasm` syntax:
//! `a -> b hsr [pathid <0..=15>] [seqnum <u16>] [netid <0..=7>] [innerethertype <u16>]`

use crate::ast::*;
use crate::builders::WireContext;
use crate::error::CompilerError;
use crate::packet::build_ethernet_and_l2;
use alloc::vec::Vec;

/// Builds a 6-byte IEC 62439-3 HSR tag and appended payload (excluding Ethernet II header).
pub fn build_hsr_payload(spec: &HsrSpec, payload: &[u8]) -> Vec<u8> {
    let path_nibble: u16 = match (spec.path_id, spec.net_id) {
        (Some(p), Some(n)) => u16::from(((n & 0x07) << 1) | (p & 0x01)),
        (Some(p), None) => u16::from(p & 0x0F),
        (None, Some(n)) => u16::from((n & 0x07) << 1),
        (None, None) => 0,
    };
    let lsdu_size = 6usize.saturating_add(payload.len()).min(0x0FFF) as u16;
    let path_and_lsdu = (path_nibble << 12) | (lsdu_size & 0x0FFF);
    let seq_num = spec.seq_num.unwrap_or(1);
    let inner_et = spec.inner_ethertype.unwrap_or(0x88B5);

    let mut out = Vec::with_capacity(6 + payload.len());
    out.extend_from_slice(&path_and_lsdu.to_be_bytes());
    out.extend_from_slice(&seq_num.to_be_bytes());
    out.extend_from_slice(&inner_et.to_be_bytes());
    if !payload.is_empty() {
        out.extend_from_slice(payload);
    }
    out
}

/// Builds a complete IEEE 802.3 Ethernet II HSR wire frame (`EtherType = 0x892F`).
///
/// # Errors
/// Returns `CompilerError::BackendError` if L2 framing encounters invalid context constraints.
pub fn build_hsr_frame(
    ctx: &WireContext,
    spec: &HsrSpec,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let pdu = build_hsr_payload(spec, payload);
    let dst_mac = ctx.l2.dst_mac.unwrap_or(ctx.dst_mac);
    Ok(build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x892F,
        &pdu,
    ))
}
