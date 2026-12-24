//! MPLS Inferred Loss Measurement (RFC 6374 ILM) (`mplspmilm`) Layer 2 wire builder.
//!
//! Standard: RFC 6374 (GAL Label 13 + G-ACh 0x000B).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::MplspmilmSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `mplspmilm` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0xD1, 0x01, 0x10, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// Builds a `mplspmilm` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_mplspmilm_frame(
    ctx: &WireContext<'_>,
    spec: &MplspmilmSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ver = spec.ver.unwrap_or(0);
    let pmflags = spec.pmflags.unwrap_or(0);
    let dflags = spec.dflags.unwrap_or(0);
    if ver > 15 || pmflags > 15 || dflags > 15 {
        return Err(CompilerError::BackendError(String::from(
            "mplspmilm nibble field exceeds 4-bit limit",
        )));
    }
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    body[8] = (ver << 4) | pmflags;
    if let Some(ctrlcode) = spec.ctrlcode {
        body[9] = ctrlcode;
    }
    body[12] = dflags << 4;
    if let Some(otf) = spec.otf {
        body[13] = otf;
    }
    if let Some(sessionid) = spec.sessionid {
        body[16..20].copy_from_slice(&sessionid.to_be_bytes());
    }
    if let Some(counter1) = spec.counter1 {
        body[32..40].copy_from_slice(&counter1.to_be_bytes());
    }
    if let Some(counter2) = spec.counter2 {
        body[40..48].copy_from_slice(&counter2.to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x8847,
        &body,
    ))
}
