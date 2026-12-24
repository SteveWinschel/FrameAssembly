//! MPLS Inferred Loss + Delay Measurement (RFC 6374 ILM+DM) (`mplspmilmdm`) Layer 2 wire builder.
//!
//! Standard: RFC 6374 (GAL Label 13 + G-ACh 0x000E).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::MplspmilmdmSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `mplspmilmdm` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0xD1, 0x01, 0x10, 0x00, 0x00, 0x0E, 0x00, 0x00, 0x00, 0x4C, 0x00, 0x33, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// Builds a `mplspmilmdm` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_mplspmilmdm_frame(
    ctx: &WireContext<'_>,
    spec: &MplspmilmdmSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ver = spec.ver.unwrap_or(0);
    let pmflags = spec.pmflags.unwrap_or(0);
    let qtf = spec.qtf.unwrap_or(0);
    let rtf = spec.rtf.unwrap_or(3);
    let rptf = spec.rptf.unwrap_or(3);
    if ver > 15 || pmflags > 15 || qtf > 15 || rtf > 15 || rptf > 15 {
        return Err(CompilerError::BackendError(String::from(
            "mplspmilmdm nibble field exceeds 4-bit limit",
        )));
    }
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    body[8] = (ver << 4) | pmflags;
    if let Some(ctrlcode) = spec.ctrlcode {
        body[9] = ctrlcode;
    }
    body[12] = qtf << 4;
    body[13] = (rtf << 4) | rptf;
    if let Some(sessionid) = spec.sessionid {
        body[16..20].copy_from_slice(&sessionid.to_be_bytes());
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
