//! CP2179 SCADA Protocol (`cp2179`) Layer 7 wire payload builder.
//!
//! Standard: CP2179 SCADA RTU-Master Protocol.

use alloc::vec::Vec;

use crate::ast::Cp2179Spec;
use crate::builders::WireContext;

/// Default 4-byte zero payload trailer.
pub(crate) const DEFAULT_DATA: &[u8] = &[0x00; 4];

/// Builds a `cp2179` wire payload from `spec` and `payload_bytes`.
pub fn build_cp2179_payload(
    _ctx: &WireContext<'_>,
    spec: &Cp2179Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let mut out = Vec::with_capacity(4 + data.len() + payload_bytes.len());
    out.push(spec.rtuaddr.unwrap_or(1));
    out.push(spec.func.unwrap_or(2));
    out.push(spec.masteraddr.unwrap_or(0));
    out.push(u8::from(spec.reqframe.unwrap_or(false)));
    out.extend_from_slice(data);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
