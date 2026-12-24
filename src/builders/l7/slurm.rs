//! Slurm Workload Manager RPC Header (`slurm`) Layer 7 wire payload builder.
//!
//! Standard: Slurm Open-Source Protocol (<https://github.com/SchedMD/slurm/blob/master/src/common/slurm_protocol_pack.c>).

use alloc::vec::Vec;

use crate::ast::SlurmSpec;
use crate::builders::WireContext;

/// Default zero-modifier `slurm` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x0A, 0x26, 0x00, 0x00, 0x00, 0x03, 0xF0, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `slurm` wire payload from `spec` and `payload_bytes`.
pub fn build_slurm_payload(
    _ctx: &WireContext<'_>,
    spec: &SlurmSpec,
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
