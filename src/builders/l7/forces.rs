//! IETF ForCES Protocol (`forces`) Layer 7 wire payload builder.
//!
//! Standard: RFC 5810 Forwarding and Control Element Separation.

use alloc::vec::Vec;

use crate::ast::ForcesSpec;
use crate::builders::WireContext;

/// Builds a `forces` RFC 5810 wire payload from `spec` and `payload_bytes`.
pub fn build_forces_payload(
    _ctx: &WireContext<'_>,
    spec: &ForcesSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1) & 0x0F;
    let msgtype = spec.msgtype.unwrap_or(6);
    let srcid = spec.srcid.unwrap_or(1);
    let dstid = spec.dstid.unwrap_or(2);
    let correlator = spec.correlator.unwrap_or(1);
    let flags = spec.flags.unwrap_or(0);
    let tlvtype = spec.tlvtype.unwrap_or(1);
    let body = spec.body.as_deref().unwrap_or(&[]);
    let auto_tlv_len = u16::try_from(4usize.saturating_add(body.len())).unwrap_or(u16::MAX);
    let tlvlen = spec.tlvlen.unwrap_or(auto_tlv_len);
    let total_bytes = 28usize.saturating_add(body.len());
    let auto_words = u16::try_from(total_bytes.div_ceil(4)).unwrap_or(u16::MAX);
    let lenwords = spec.lenwords.unwrap_or(auto_words);

    let mut out = Vec::with_capacity(total_bytes + payload_bytes.len());
    out.push(version << 4);
    out.push(msgtype);
    out.extend_from_slice(&lenwords.to_be_bytes());
    out.extend_from_slice(&srcid.to_be_bytes());
    out.extend_from_slice(&dstid.to_be_bytes());
    out.extend_from_slice(&correlator.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&tlvtype.to_be_bytes());
    out.extend_from_slice(&tlvlen.to_be_bytes());
    if !body.is_empty() {
        out.extend_from_slice(body);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
