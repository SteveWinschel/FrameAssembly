//! AUTOSAR UDP Network Management (`autosarnm`) Layer 7 wire payload builder.
//!
//! Standard: AUTOSAR Specification of UDP Network Management.

use alloc::vec::Vec;

use crate::ast::AutosarnmSpec;
use crate::builders::WireContext;

/// Default 6-byte zero NM user data slice.
pub(crate) const DEFAULT_USERDATA: &[u8] = &[0x00; 6];

/// Builds an `autosarnm` wire payload from `spec` and `payload_bytes`.
pub fn build_autosarnm_payload(
    _ctx: &WireContext<'_>,
    spec: &AutosarnmSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let userdata = spec.userdata.as_deref().unwrap_or(DEFAULT_USERDATA);
    let mut body = Vec::with_capacity(2 + userdata.len() + payload_bytes.len());
    body.push(spec.nodeid.unwrap_or(1));
    body.push(spec.cbv.unwrap_or(0));
    body.extend_from_slice(userdata);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
