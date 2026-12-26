//! Apache Etch Binary RPC Protocol (`etch`) Layer 7 wire payload builder.
//!
//! Standard: Apache Etch Wire Protocol.

use alloc::vec::Vec;

use crate::ast::EtchSpec;
use crate::builders::WireContext;

/// Default Etch packet magic signature (`0xDEADBEEF`).
pub(crate) const DEFAULT_SIGNATURE: u32 = 0xDEAD_BEEF;

/// Default single-byte Etch struct terminator (`0x81`).
pub(crate) const DEFAULT_BODY_BYTES: &[u8] = &[0x81];

/// Builds an `etch` wire payload from `spec` and `payload_bytes`.
pub fn build_etch_payload(
    _ctx: &WireContext<'_>,
    spec: &EtchSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let signature = spec.signature.unwrap_or(DEFAULT_SIGNATURE);
    let version = spec.version.unwrap_or(3);
    let typecode = spec.typecode.unwrap_or(1);
    let body = spec.body.as_deref().unwrap_or(DEFAULT_BODY_BYTES);
    let auto_len = u32::try_from(5usize.saturating_add(body.len())).unwrap_or(u32::MAX);
    let msglength = spec.msglength.unwrap_or(auto_len);

    let mut out = Vec::with_capacity(13 + body.len() + payload_bytes.len());
    out.extend_from_slice(&signature.to_be_bytes());
    out.extend_from_slice(&msglength.to_be_bytes());
    out.push(version);
    out.extend_from_slice(&typecode.to_be_bytes());
    out.extend_from_slice(body);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
