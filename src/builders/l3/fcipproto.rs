//! Fibre Channel over IP (IANA 133) (`fcipproto`) Layer 3 wire payload builder.
//!
//! Standard: RFC 6172 / IANA 133 (pre-standard raw IP FC encapsulation).

use alloc::vec::Vec;

use crate::ast::FcipprotoSpec;
use crate::builders::WireContext;

/// Builds a `fcipproto` wire payload from `spec` and `payload_bytes`.
pub fn build_fcipproto_payload(
    _ctx: &WireContext<'_>,
    spec: &FcipprotoSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let rctl = spec.rctl.unwrap_or(6);
    let did = spec.did.unwrap_or(1) & 0x00FF_FFFF;
    let csctl = spec.csctl.unwrap_or(0);
    let sid = spec.sid.unwrap_or(2) & 0x00FF_FFFF;
    let fctype = spec.fctype.unwrap_or(8);
    let fctl = spec.fctl.unwrap_or(0x29_0000) & 0x00FF_FFFF;
    let seqid = spec.seqid.unwrap_or(0);
    let seqcnt = spec.seqcnt.unwrap_or(0);
    let oxid = spec.oxid.unwrap_or(1);
    let rxid = spec.rxid.unwrap_or(0xFFFF);
    let mut body = Vec::with_capacity(24 + payload_bytes.len());
    body.push(rctl);
    body.extend_from_slice(&did.to_be_bytes()[1..4]);
    body.push(csctl);
    body.extend_from_slice(&sid.to_be_bytes()[1..4]);
    body.push(fctype);
    body.extend_from_slice(&fctl.to_be_bytes()[1..4]);
    body.push(seqid);
    body.push(0);
    body.extend_from_slice(&seqcnt.to_be_bytes());
    body.extend_from_slice(&oxid.to_be_bytes());
    body.extend_from_slice(&rxid.to_be_bytes());
    body.extend_from_slice(&[0u8; 4]);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
