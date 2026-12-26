//! Card Application Toolkit Transport Protocol (`cattp`) Layer 7 wire payload builder.
//!
//! Standard: ETSI TS 102 127 CAT-TP Transport Protocol.

use alloc::vec::Vec;

use crate::ast::CattpSpec;
use crate::builders::WireContext;
use crate::builders::carriers::internet_checksum;

/// Builds a `cattp` wire payload from `spec` and `payload_bytes`.
pub fn build_cattp_payload(
    _ctx: &WireContext<'_>,
    spec: &CattpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let body_bytes = spec.body.as_deref().unwrap_or(&[]);
    let datalen = spec
        .datalen
        .unwrap_or_else(|| u16::try_from(body_bytes.len()).unwrap_or(u16::MAX));
    let mut out = Vec::with_capacity(18 + body_bytes.len() + payload_bytes.len());
    out.push(spec.flags.unwrap_or(0x08));
    out.push(0x00);
    out.push(0x00);
    out.push(spec.hlen.unwrap_or(18));
    out.extend_from_slice(&spec.csport.unwrap_or(1000).to_be_bytes());
    out.extend_from_slice(&spec.cdport.unwrap_or(1000).to_be_bytes());
    out.extend_from_slice(&datalen.to_be_bytes());
    out.extend_from_slice(&spec.seqno.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.ackno.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.winsize.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&[0x00, 0x00]);
    out.extend_from_slice(body_bytes);

    let checksum = spec.checksum.unwrap_or_else(|| internet_checksum(&out));
    let cb = checksum.to_be_bytes();
    if let Some(slot) = out.get_mut(16..18) {
        slot.copy_from_slice(&cb);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
