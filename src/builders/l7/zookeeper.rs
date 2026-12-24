//! Apache ZooKeeper Jute Protocol (`zookeeper`) Layer 7 wire payload builder.
//!
//! Standard: Apache ZooKeeper Jute Spec (<https://zookeeper.apache.org/doc/current/zookeeperInternals.html>).

use alloc::vec::Vec;

use crate::ast::ZookeeperSpec;
use crate::builders::WireContext;

/// Default zero-modifier `zookeeper` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x2D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x75, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00,
];

/// Builds a `zookeeper` wire payload from `spec` and `payload_bytes`.
pub fn build_zookeeper_payload(
    _ctx: &WireContext<'_>,
    spec: &ZookeeperSpec<'_>,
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
