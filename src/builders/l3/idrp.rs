//! Inter-Domain Routing Protocol (ISO/IEC 10747 IDRP) (`idrp`) Layer 3 wire payload builder.
//!
//! Standard: ISO/IEC 10747:1993 (IANA 45).

use alloc::vec::Vec;

use crate::ast::IdrpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `idrp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x85, 0x00, 0x1D, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `idrp` wire payload from `spec` and `payload_bytes`.
pub fn build_idrp_payload(
    _ctx: &WireContext<'_>,
    spec: &IdrpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let pid = spec.pid.unwrap_or(0x85);
    let pdulen = spec.pdulen.unwrap_or(29);
    let pdutype = spec.pdutype.unwrap_or(1);
    let seqnum = spec.seqnum.unwrap_or(0);
    let acknum32 = spec.acknum32.unwrap_or(0);
    let coffset = spec.coffset.unwrap_or(0);
    let val = spec.validation.as_deref().unwrap_or(&DEFAULT_BODY[13..]);
    let mut body = Vec::with_capacity(29 + payload_bytes.len());
    body.push(pid);
    body.extend_from_slice(&pdulen.to_be_bytes());
    body.push(pdutype);
    body.extend_from_slice(&seqnum.to_be_bytes());
    body.extend_from_slice(&acknum32.to_be_bytes());
    body.push(coffset);
    let mut v16 = [0u8; 16];
    let n = val.len().min(16);
    v16[..n].copy_from_slice(&val[..n]);
    body.extend_from_slice(&v16);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
