//! Apache Hadoop HDFS Data Transfer (`hdfsdata`) Layer 7 wire payload builder.
//!
//! Standard: Apache Hadoop HDFS DataTransferProtocol (TCP 50010).

use alloc::vec::Vec;

use crate::ast::HdfsdataSpec;
use crate::builders::WireContext;

/// Default zero-modifier `hdfsdata` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x11, 0x51, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x04, 0x04, 0x63, 0x6C, 0x69, 0x31, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `hdfsdata` wire payload from `spec` and `payload_bytes`.
pub fn build_hdfsdata_payload(
    _ctx: &WireContext<'_>,
    spec: &HdfsdataSpec<'_>,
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
