//! ITU-T H.283 Logical Channel Transport (`lct`) Layer 7 wire payload builder.
//!
//! Standard: ITU-T Recommendation H.283 (LCT over UDP).

use alloc::vec::Vec;

use crate::ast::LctSpec;
use crate::builders::WireContext;

/// Builds an `lct` wire payload from `spec` and `payload_bytes`.
pub fn build_lct_payload(_ctx: &WireContext<'_>, spec: &LctSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let version = spec.version.unwrap_or(1) & 0x0F;
    let hdrlen = spec.hdrlen.unwrap_or(0);
    let flags = spec.flags.unwrap_or(0);
    let ts = spec.ts.unwrap_or(0);
    let seqnum = spec.seqnum.unwrap_or(0);

    let mut out = Vec::with_capacity(16 + payload_bytes.len());
    out.push(version << 4);
    out.push(hdrlen);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&ts.to_be_bytes());
    out.extend_from_slice(&seqnum.to_be_bytes());
    out.extend_from_slice(&[0u8; 4]);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
