//! Pegasus Lightweight Stream Control (`lsc`) Layer 7 wire payload builder.
//!
//! Standard: Time Warner / Pegasus Lightweight Stream Control (LSC, CableLabs).

use alloc::vec::Vec;

use crate::ast::LscSpec;
use crate::builders::WireContext;

/// Builds an `lsc` wire payload from `spec` and `payload_bytes`.
pub fn build_lsc_payload(_ctx: &WireContext<'_>, spec: &LscSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let version = spec.version.unwrap_or(1);
    let transid = spec.transid.unwrap_or(1);
    let opcode = spec.opcode.unwrap_or(1);
    let statuscode = spec.statuscode.unwrap_or(0);
    let streamhandle = spec.streamhandle.unwrap_or(0x64);
    let startnpt = spec.startnpt.unwrap_or(0);
    let stopnpt = spec.stopnpt.unwrap_or(0);
    let currentnpt = spec.currentnpt.unwrap_or(0);
    let scalenum = spec.scalenum.unwrap_or(0);
    let scaledenum = spec.scaledenum.unwrap_or(0);

    let mut out = Vec::with_capacity(25 + payload_bytes.len());
    out.push(version);
    out.push(transid);
    out.push(opcode);
    out.push(statuscode);
    out.extend_from_slice(&streamhandle.to_be_bytes());
    out.extend_from_slice(&startnpt.to_be_bytes());
    out.extend_from_slice(&stopnpt.to_be_bytes());
    out.extend_from_slice(&currentnpt.to_be_bytes());
    out.extend_from_slice(&scalenum.to_be_bytes());
    out.extend_from_slice(&scaledenum.to_be_bytes());
    if let Some(mode) = spec.mode {
        out.push(mode);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
