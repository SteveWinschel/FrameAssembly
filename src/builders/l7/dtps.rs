//! DOF Tunnel Protocol Stack (`dtps`) Layer 7 wire payload builder.
//!
//! Standard: OpenDOF Tunnel Protocol v0 (TCP 8567).

use alloc::vec::Vec;

use crate::ast::DtpsSpec;
use crate::builders::WireContext;

/// Default 2-byte zero DOF tunnel data payload.
pub(crate) const DEFAULT_DATA: &[u8] = &[0x00, 0x00];

/// Builds a `dtps` wire payload from `spec` and `payload_bytes`.
pub fn build_dtps_payload(
    _ctx: &WireContext<'_>,
    spec: &DtpsSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let length = spec
        .length
        .unwrap_or_else(|| u16::try_from(data.len()).unwrap_or(u16::MAX));
    let mut out = Vec::with_capacity(3 + data.len() + payload_bytes.len());
    out.push(spec.version.unwrap_or(0));
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(data);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
