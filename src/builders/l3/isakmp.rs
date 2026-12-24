//! ISAKMP / IKEv1 (`isakmp`) Layer 3 wire payload builder.
//!
//! Standard: RFC 2408 (ISAKMP) / RFC 2409 (IKEv1).

use alloc::vec::Vec;

use crate::ast::IsakmpSpec;
use crate::builders::WireContext;

/// Builds a `isakmp` wire payload from `spec` and `payload_bytes`.
pub fn build_isakmp_payload(
    _ctx: &WireContext<'_>,
    spec: &IsakmpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut ispi = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    if let Some(s) = spec.ispi.as_deref() {
        let n = s.len().min(8);
        ispi[..n].copy_from_slice(&s[..n]);
    }
    let mut rspi = [0u8; 8];
    if let Some(s) = spec.rspi.as_deref() {
        let n = s.len().min(8);
        rspi[..n].copy_from_slice(&s[..n]);
    }
    let nextpayload = spec.nextpayload.unwrap_or(0);
    let majorver = spec.majorver.unwrap_or(1) & 0x0F;
    let minorver = spec.minorver.unwrap_or(0) & 0x0F;
    let exchangetype = spec.exchangetype.unwrap_or(2);
    let flags = spec.flags.unwrap_or(0);
    let msgid = spec.msgid.unwrap_or(0);
    let vid = spec.vendorid.as_deref().unwrap_or(&[]);
    let total_len = 28usize
        .saturating_add(vid.len())
        .saturating_add(payload_bytes.len());
    let mut body = Vec::with_capacity(total_len);
    body.extend_from_slice(&ispi);
    body.extend_from_slice(&rspi);
    body.push(nextpayload);
    body.push((majorver << 4) | minorver);
    body.push(exchangetype);
    body.push(flags);
    body.extend_from_slice(&msgid.to_be_bytes());
    body.extend_from_slice(&(u32::try_from(total_len).unwrap_or(u32::MAX)).to_be_bytes());
    if !vid.is_empty() {
        body.extend_from_slice(vid);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
