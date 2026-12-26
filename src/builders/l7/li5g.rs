//! ETSI 5G Lawful Interception (X2/X3) (`li5g`) Layer 7 wire payload builder.
//!
//! Standard: ETSI TS 103 221-2 (Internal Network Interface X2/X3 for 5G LI).

use alloc::vec::Vec;

use crate::ast::Li5gSpec;
use crate::builders::WireContext;

/// Appends one ETSI TS 103 221-2 conditional attribute TLV `(type u16 BE, len u16 BE, value)`.
fn push_attr_tlv(out: &mut Vec<u8>, attr_type: u16, value: &[u8]) {
    let len = u16::try_from(value.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&attr_type.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&value[..usize::from(len)]);
}

/// Builds an ETSI TS 103 221-2 `li5g` 40-byte mandatory header plus optional TLVs and `payload_bytes`.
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

    let mut attrs = Vec::new();
    if let Some(domainid) = spec.domainid.as_deref() {
        push_attr_tlv(&mut attrs, 5, domainid);
    }
    if let Some(nfid) = spec.nfid.as_deref() {
        push_attr_tlv(&mut attrs, 6, nfid);
    }
    if let Some(seqnum) = spec.seqnum {
        push_attr_tlv(&mut attrs, 8, &seqnum.to_be_bytes());
    }
    let hdrlen = u32::try_from(40usize.saturating_add(attrs.len())).unwrap_or(u32::MAX);

    let mut out = Vec::with_capacity(40 + attrs.len() + payload_bytes.len());
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&pdutype.to_be_bytes());
    out.extend_from_slice(&hdrlen.to_be_bytes());
    out.extend_from_slice(&paylen.to_be_bytes());
    out.extend_from_slice(&payloadfmt.to_be_bytes());
    out.extend_from_slice(&direction.to_be_bytes());
    out.extend_from_slice(&xid);
    out.extend_from_slice(&cid.to_be_bytes());
    out.extend_from_slice(&attrs);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
