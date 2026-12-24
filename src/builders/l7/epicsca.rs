//! EPICS Channel Access (CA) (`epicsca`) Layer 7 wire payload builder.
//!
//! Standard: EPICS CA Protocol Specification v4.13 (<https://epics.anl.gov/base/R3-16/0-docs/CAproto/index.html>).

use alloc::vec::Vec;

use crate::ast::EpicscaSpec;
use crate::builders::WireContext;

/// Builds an `epicsca` wire payload from `spec` and `payload_bytes`.
pub fn build_epicsca_payload(
    _ctx: &WireContext<'_>,
    spec: &EpicscaSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let body = spec.body.as_deref().unwrap_or(&[]);
    let paylen = spec
        .paylen
        .unwrap_or_else(|| u16::try_from(body.len()).unwrap_or(u16::MAX));
    let mut out = Vec::with_capacity(16 + body.len() + payload_bytes.len());
    out.extend_from_slice(&spec.cmd.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&paylen.to_be_bytes());
    out.extend_from_slice(&spec.datatype.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.datacount.unwrap_or(13).to_be_bytes());
    out.extend_from_slice(&spec.param1.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.param2.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(body);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
