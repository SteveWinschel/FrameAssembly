//! FIX Simple Binary Encoding (SBE) w/ SOFH (`fixsbe`) Layer 7 wire payload builder.
//!
//! Standard: FIX SBE v2 / SOFH v1 (<https://www.fixtrading.org/standards/sbe/>).

use alloc::vec::Vec;

use crate::ast::FixsbeSpec;
use crate::builders::WireContext;

/// Builds a `fixsbe` wire payload from `spec` and `payload_bytes`.
pub fn build_fixsbe_payload(
    _ctx: &WireContext<'_>,
    spec: &FixsbeSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let enctype = spec.enctype.unwrap_or(0xEB50);
    let blocklen = spec.blocklen.unwrap_or(0);
    let templateid = spec.templateid.unwrap_or(1);
    let schemaid = spec.schemaid.unwrap_or(1);
    let schemaver = spec.schemaver.unwrap_or(1);
    let sbe_body = spec.body.as_deref().unwrap_or(&[]);
    let msglen = spec.msglen.unwrap_or_else(|| {
        u32::try_from(14usize.saturating_add(sbe_body.len())).unwrap_or(u32::MAX)
    });

    let mut out = Vec::with_capacity(14 + sbe_body.len() + payload_bytes.len());
    out.extend_from_slice(&msglen.to_be_bytes());
    out.extend_from_slice(&enctype.to_be_bytes());
    if enctype == 0x50EB {
        out.extend_from_slice(&blocklen.to_be_bytes());
        out.extend_from_slice(&templateid.to_be_bytes());
        out.extend_from_slice(&schemaid.to_be_bytes());
        out.extend_from_slice(&schemaver.to_be_bytes());
    } else {
        out.extend_from_slice(&blocklen.to_le_bytes());
        out.extend_from_slice(&templateid.to_le_bytes());
        out.extend_from_slice(&schemaid.to_le_bytes());
        out.extend_from_slice(&schemaver.to_le_bytes());
    }
    out.extend_from_slice(sbe_body);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
