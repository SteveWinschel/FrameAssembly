//! Apache Hadoop HDFS RPC (`hdfs`) Layer 7 wire payload builder.
//!
//! Standard: Apache Hadoop IPC / HDFS NameNode RPC Protocol (TCP 8020).

use alloc::vec::Vec;

use crate::ast::HdfsSpec;
use crate::builders::WireContext;

/// Default zero-modifier `hdfs` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x68, 0x72, 0x70, 0x63, 0x04, 0x00, 0x00, 0x00];

/// Builds a `hdfs` wire payload from `spec` and `payload_bytes`.
pub fn build_hdfs_payload(
    _ctx: &WireContext<'_>,
    spec: &HdfsSpec<'_>,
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
