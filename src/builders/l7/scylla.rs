//! ScyllaDB Internal Seastar RPC (`scylla`) Layer 7 wire payload builder.
//!
//! Standard: ScyllaDB Seastar RPC Wire Format (Wireshark packet-scylla.c).

use alloc::vec::Vec;

use crate::ast::ScyllaSpec;
use crate::builders::WireContext;

/// Default zero-modifier `scylla` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `scylla` wire payload from `spec` and `payload_bytes`.
pub fn build_scylla_payload(
    _ctx: &WireContext<'_>,
    spec: &ScyllaSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == ScyllaSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(&[]);
    let has_ext = spec.length.is_some() || spec.data.is_some();
    let mut out =
        Vec::with_capacity(16 + if has_ext { 4 + data.len() } else { 0 } + payload_bytes.len());
    out.extend_from_slice(&spec.verb.unwrap_or(4).to_le_bytes());
    out.extend_from_slice(&spec.msgid.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.timeout.unwrap_or(0).to_le_bytes());
    if has_ext {
        let len = spec
            .length
            .unwrap_or_else(|| u32::try_from(data.len()).unwrap_or(u32::MAX));
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(data);
    }
    out.extend_from_slice(payload_bytes);
    out
}
