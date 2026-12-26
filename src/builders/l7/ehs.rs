//! ESA Enhanced Header Space (EHS) (`ehs`) Layer 7 wire payload builder.
//!
//! Standard: NASA/ESA Enhanced HOSC System (EHS) Protocol.

use alloc::vec::Vec;

use crate::ast::EhsSpec;
use crate::builders::WireContext;

/// Default 16-byte EHS header length.
pub(crate) const HEADER_LEN: usize = 16;

/// Builds an `ehs` wire payload from `spec` and `payload_bytes`.
pub fn build_ehs_payload(_ctx: &WireContext<'_>, spec: &EhsSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let version = spec.version.unwrap_or(2) & 0x0F;
    let project = spec.project.unwrap_or(0) & 0x0F;
    let supportmode = spec.supportmode.unwrap_or(0) & 0x0F;
    let datamode = spec.datamode.unwrap_or(0) & 0x0F;
    let mission = spec.mission.unwrap_or(0);
    let proto = spec.proto.unwrap_or(0);
    let extra = spec.body.as_deref().unwrap_or(&[]);

    let mut out = Vec::with_capacity(HEADER_LEN + extra.len() + payload_bytes.len());
    out.push((version << 4) | project);
    out.push((supportmode << 4) | datamode);
    out.push(mission);
    out.push(proto);
    out.extend_from_slice(&[0u8; 12]);
    if !extra.is_empty() {
        out.extend_from_slice(extra);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
