//! Huawei FP Multiplexing Header (`fpmux`) Layer 7 wire payload builder.
//!
//! Standard: Huawei Iub/FP Multiplexing Header over UDP.

use alloc::vec::Vec;

use crate::ast::FpmuxSpec;
use crate::builders::WireContext;

/// Default single-byte multiplexed FP payload (`0xAA`).
pub(crate) const DEFAULT_FP_BODY: &[u8] = &[0xAA];

/// Builds an `fpmux` wire payload from `spec` and `payload_bytes`.
pub fn build_fpmux_payload(
    _ctx: &WireContext<'_>,
    spec: &FpmuxSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let uid = spec.uid.unwrap_or(0x0101) & 0x7FFF;
    let extflag = spec.extflag.unwrap_or(false);
    let body = spec.body.as_deref().unwrap_or(DEFAULT_FP_BODY);
    let auto_len = u8::try_from(body.len()).unwrap_or(u8::MAX);
    let length = spec.length.unwrap_or(auto_len);
    let header_word = uid | if extflag { 0x8000 } else { 0 };

    let mut out = Vec::with_capacity(3 + body.len() + payload_bytes.len());
    out.extend_from_slice(&header_word.to_be_bytes());
    out.push(length);
    out.extend_from_slice(body);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
