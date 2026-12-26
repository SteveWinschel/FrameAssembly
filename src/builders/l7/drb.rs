//! Distributed Ruby (DRb) Protocol (`drb`) Layer 7 wire payload builder.
//!
//! Standard: Ruby Standard Library DRb Wire Protocol (TCP 8787).

use alloc::vec::Vec;

use crate::ast::DrbSpec;
use crate::builders::WireContext;

/// Default 3-byte Ruby Marshal 4.8 `nil` (`0x04 0x08 0x30`).
pub(crate) const DEFAULT_MARSHAL: &[u8] = &[0x04, 0x08, 0x30];

/// Appends a big-endian `u32` length-prefixed DRb Marshal field to `out`.
fn push_field(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Builds a `drb` wire payload from `spec` and `payload_bytes`.
pub fn build_drb_payload(_ctx: &WireContext<'_>, spec: &DrbSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let reftag = spec.reftag.as_deref().unwrap_or(DEFAULT_MARSHAL);
    let msgid = spec.msgid.as_deref().unwrap_or(DEFAULT_MARSHAL);
    let arglen = spec.arglen.as_deref().unwrap_or(DEFAULT_MARSHAL);
    let block = spec.block.as_deref().unwrap_or(DEFAULT_MARSHAL);
    let mut out = Vec::with_capacity(
        16 + reftag.len() + msgid.len() + arglen.len() + block.len() + payload_bytes.len(),
    );
    push_field(&mut out, reftag);
    push_field(&mut out, msgid);
    push_field(&mut out, arglen);
    push_field(&mut out, block);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
