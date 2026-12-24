//! MPLS-TP Protection State Coordination (RFC 6378 PSC) (`mplspsc`) Layer 2 wire builder.
//!
//! Standard: RFC 6378 (GAL Label 13 + G-ACh 0x0024).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::MplspscSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `mplspsc` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0xD1, 0x01, 0x10, 0x00, 0x00, 0x24, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `mplspsc` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_mplspsc_frame(
    ctx: &WireContext<'_>,
    spec: &MplspscSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ver = spec.ver.unwrap_or(1);
    let req = spec.req.unwrap_or(0);
    let pt = spec.pt.unwrap_or(0);
    let rev = spec.rev.unwrap_or(false);
    if ver > 3 || req > 15 || pt > 3 {
        return Err(CompilerError::BackendError(String::from(
            "mplspsc bitfield out of range",
        )));
    }
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    body[8] = (ver << 4) | req;
    body[9] = (pt << 6) | (u8::from(rev) << 5);
    if let Some(fpath) = spec.fpath {
        body[10] = fpath;
    }
    if let Some(dpath) = spec.dpath {
        body[11] = dpath;
    }
    if let Some(tlvlen) = spec.tlvlen {
        body[12..14].copy_from_slice(&tlvlen.to_be_bytes());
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
