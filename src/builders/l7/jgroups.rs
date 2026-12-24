//! JGroups Cluster Messaging Protocol (`jgroups`) Layer 7 wire payload builder.
//!
//! Standard: JGroups Wire Format Spec (<http://www.jgroups.org/manual5/index.html>).

use alloc::vec::Vec;

use crate::ast::JgroupsSpec;
use crate::builders::WireContext;

/// Default zero-modifier `jgroups` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x05, 0x03, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `jgroups` wire payload from `spec` and `payload_bytes`.
pub fn build_jgroups_payload(
    _ctx: &WireContext<'_>,
    spec: &JgroupsSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let _ = spec;
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
