//! MPLS PW Ethernet Control Word (RFC 4448/4385) (`pwethcw`) Layer 2 wire builder.
//!
//! Standard: RFC 4385 / RFC 4448 (MPLS 0x8847 + CW nibble 0x0).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::PwethcwSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `pwethcw` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x06, 0x41, 0x40, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x5E, 0x00, 0x01, 0x01, 0x00, 0x00,
    0x5E, 0x00, 0x01, 0x02, 0x08, 0x00, 0x45, 0x00, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11,
    0x66, 0xCE, 0x0A, 0x00, 0x00, 0x01, 0x0A, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x02, 0x00, 0x08,
    0x00, 0x00,
];

/// Builds a `pwethcw` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_pwethcw_frame(
    ctx: &WireContext<'_>,
    spec: &PwethcwSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let label = spec.label.unwrap_or(100);
    let flags = spec.flags.unwrap_or(0);
    let frg = spec.frg.unwrap_or(0);
    let cwlen = spec.cwlen.unwrap_or(0);
    if label > 0x000F_FFFF || flags > 15 || frg > 3 || cwlen > 63 {
        return Err(CompilerError::BackendError(String::from(
            "pwethcw field out of range",
        )));
    }
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    let shim = (label << 12) | 0x0140;
    body[0..4].copy_from_slice(&shim.to_be_bytes());
    body[4] = flags;
    body[5] = (frg << 6) | cwlen;
    if let Some(cwseq) = spec.cwseq {
        body[6..8].copy_from_slice(&cwseq.to_be_bytes());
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
