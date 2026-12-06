//! IEEE 802.1CB FRER Redundancy Tag (R-TAG) Layer 2 wire frame builder.
//!
//! Synthesizes IEEE 802.1CB Frame Replication and Elimination for Reliability Redundancy Tag
//! (`rtag`) frames over Ethernet II (`EtherType = 0xF1C1`). Encodes the 6-byte R-TAG header
//! consisting of 2 reserved zero bytes (`0x0000`), a 16-bit big-endian FRER Sequence Number
//! (`seqnum`, default `1`), and a 16-bit encapsulated `innerethertype` (`0x88B5` local
//! experimental default), followed by any custom payload bytes.
//!
//! Canonical `.frasm` syntax:
//! `a -> b rtag [seqnum <u16>] [innerethertype <u16>]`

use crate::ast::*;
use crate::builders::WireContext;
use crate::error::CompilerError;
use crate::packet::build_ethernet_and_l2;
use alloc::vec::Vec;

/// Builds a 6-byte IEEE 802.1CB R-TAG header and appended payload (excluding Ethernet II header).
pub fn build_rtag_payload(spec: &RtagSpec, payload: &[u8]) -> Vec<u8> {
    let seq_num = spec.seq_num.unwrap_or(1);
    let inner_et = spec.inner_ethertype.unwrap_or(0x88B5);

    let mut out = Vec::with_capacity(6 + payload.len());
    out.extend_from_slice(&0_u16.to_be_bytes());
    out.extend_from_slice(&seq_num.to_be_bytes());
    out.extend_from_slice(&inner_et.to_be_bytes());
    if !payload.is_empty() {
        out.extend_from_slice(payload);
    }
    out
}

/// Builds a complete IEEE 802.3 Ethernet II R-TAG wire frame (`EtherType = 0xF1C1`).
///
/// # Errors
/// Returns `CompilerError::BackendError` if L2 framing encounters invalid context constraints.
pub fn build_rtag_frame(
    ctx: &WireContext,
    spec: &RtagSpec,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let pdu = build_rtag_payload(spec, payload);
    let dst_mac = ctx.l2.dst_mac.unwrap_or(ctx.dst_mac);
    Ok(build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0xF1C1,
        &pdu,
    ))
}
