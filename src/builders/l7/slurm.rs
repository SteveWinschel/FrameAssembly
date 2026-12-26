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
    if *spec == SlurmSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let body = spec.body.as_deref().unwrap_or(&[]);
    let frame_len = u32::try_from(10usize.saturating_add(body.len())).unwrap_or(u32::MAX);
    let bodylen = spec
        .bodylen
        .unwrap_or_else(|| u32::try_from(body.len()).unwrap_or(u32::MAX));

    let mut out = Vec::with_capacity(14 + body.len() + payload_bytes.len());
    out.extend_from_slice(&frame_len.to_be_bytes());
    out.extend_from_slice(&spec.version.unwrap_or(0x2600).to_be_bytes());
    out.extend_from_slice(&spec.flags.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.msgtype.unwrap_or(1008).to_be_bytes());
    out.extend_from_slice(&bodylen.to_be_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(payload_bytes);
    out
}
