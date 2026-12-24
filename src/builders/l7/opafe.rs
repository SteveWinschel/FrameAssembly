//! Intel Omni-Path Fabric Executive Header (`opafe`) wire payload builder.
//!
//! Standard: Intel Omni-Path Architecture Fabric Executive (TCP 3245-3248).

use alloc::vec::Vec;

use crate::ast::OpafeSpec;
use crate::builders::WireContext;

/// Default zero-modifier `opafe` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds an `opafe` wire payload from `spec` and `payload_bytes`.
pub fn build_opafe_payload(
    _ctx: &WireContext<'_>,
    spec: &OpafeSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == OpafeSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let madhex = spec.madhex.as_deref().unwrap_or(&[]);
    let base_len = 128 + madhex.len();
    let total_len = match spec.msglen {
        Some(len) if (len as usize) > base_len => (len as usize).min(65536),
        _ => base_len,
    };

    let mut out = alloc::vec![0u8; total_len];
    out[0..4].copy_from_slice(&spec.hdrver.unwrap_or(65536).to_be_bytes());
    out[4..8].copy_from_slice(&(total_len as u32).to_be_bytes());
    out[8..12].copy_from_slice(&spec.oobmagic.unwrap_or(0).to_be_bytes());
    out[24] = spec.basever.unwrap_or(0);
    out[25] = spec.mgmtclass.unwrap_or(0);
    out[26] = spec.classver.unwrap_or(0);
    out[27] = spec.method.unwrap_or(0);
    out[28..30].copy_from_slice(&spec.status.unwrap_or(0).to_be_bytes());
    out[32..40].copy_from_slice(&spec.tid.unwrap_or(0).to_be_bytes());
    out[40..42].copy_from_slice(&spec.attrid.unwrap_or(0).to_be_bytes());
    out[44..48].copy_from_slice(&spec.attrmod.unwrap_or(0).to_be_bytes());
    if !madhex.is_empty() {
        out[128..128 + madhex.len()].copy_from_slice(madhex);
    }
    out.extend_from_slice(payload_bytes);
    out
}
