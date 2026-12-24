//! Oracle Cluster File System 2 (O2NET) (`ocfs2`) Layer 7 wire payload builder.
//!
//! Standard: Linux kernel fs/ocfs2/cluster/tcp_internal.h (O2NET TCP 7777).

use alloc::vec::Vec;

use crate::ast::Ocfs2Spec;
use crate::builders::WireContext;

/// Default zero-modifier `ocfs2` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xFA, 0x55, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `ocfs2` wire payload from `spec` and `payload_bytes`.
pub fn build_ocfs2_payload(
    _ctx: &WireContext<'_>,
    spec: &Ocfs2Spec,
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
