//! ETSI 5G Lawful Interception (X2/X3) (`li5g`) Layer 7 wire payload builder.
//!
//! Standard: ETSI TS 103 221-2 (Internal Network Interface X2/X3 for 5G LI).

use alloc::vec::Vec;

use crate::ast::Li5gSpec;
use crate::builders::WireContext;

/// Builds an ETSI TS 103 221-2 `li5g` 40-byte mandatory header plus `payload_bytes`.
///
/// Note: optional conditional attribute TLVs (`seqnum`, `domainid`, `nfid`) are not encoded in
/// `DEFAULT_BODY` and remain unused.
pub fn build_li5g_payload(
    _ctx: &WireContext<'_>,
    spec: &Li5gSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(2);
    let pdutype = spec.pdutype.unwrap_or(1);
    let paylen = u32::try_from(payload_bytes.len()).unwrap_or(u32::MAX);
    let payloadfmt = spec.payloadfmt.unwrap_or(0);
    let direction = spec.direction.unwrap_or(0);
    let mut xid = [0u8; 16];
    if let Some(src) = spec.xid.as_deref() {
        let n = src.len().min(16);
        xid[..n].copy_from_slice(&src[..n]);
    }
    let cid = spec.cid.unwrap_or(0);

    let mut out = Vec::with_capacity(40 + payload_bytes.len());
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&pdutype.to_be_bytes());
    out.extend_from_slice(&40u32.to_be_bytes());
    out.extend_from_slice(&paylen.to_be_bytes());
    out.extend_from_slice(&payloadfmt.to_be_bytes());
    out.extend_from_slice(&direction.to_be_bytes());
    out.extend_from_slice(&xid);
    out.extend_from_slice(&cid.to_be_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
