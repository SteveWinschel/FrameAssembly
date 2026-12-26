//! Microsoft DeskTop PassThrough Protocol (`dtpt`) Layer 7 wire payload builder.
//!
//! Standard: Microsoft ActiveSync DTPT Protocol (TCP 5721).

use alloc::vec::Vec;

use crate::ast::DtptSpec;
use crate::builders::WireContext;

/// Default 12-byte zero DTPT payload trailer.
pub(crate) const DEFAULT_DATA: &[u8] = &[0x00; 12];

/// Builds a `dtpt` wire payload from `spec` and `payload_bytes`.
pub fn build_dtpt_payload(
    _ctx: &WireContext<'_>,
    spec: &DtptSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let mut out = Vec::with_capacity(8 + data.len() + payload_bytes.len());
    out.push(spec.version.unwrap_or(1));
    out.push(spec.msgtype.unwrap_or(9));
    out.extend_from_slice(&spec.flags.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.sessionid.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(data);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
