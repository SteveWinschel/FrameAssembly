//! MPLS PW Ethernet No Control Word (RFC 4448) (`pwethnocw`) Layer 2 wire builder.
//!
//! Standard: RFC 4448 (MPLS 0x8847 raw inner Ethernet).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::PwethnocwSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `pwethnocw` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x06, 0x41, 0x40, 0x00, 0x00, 0x5E, 0x00, 0x01, 0x01, 0x00, 0x00, 0x5E, 0x00, 0x01, 0x02,
    0x08, 0x00, 0x45, 0x00, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x66, 0xCE, 0x0A, 0x00,
    0x00, 0x01, 0x0A, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x02, 0x00, 0x08, 0x00, 0x00,
];

/// Builds a `pwethnocw` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_pwethnocw_frame(
    ctx: &WireContext<'_>,
    spec: &PwethnocwSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == PwethnocwSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        if !payload_bytes.is_empty() {
            body.extend_from_slice(payload_bytes);
        }
        return Ok(crate::packet::build_ethernet_and_l2(
            ctx.src_mac,
            ctx.dst_mac,
            ctx.l2,
            0x8847,
            &body,
        ));
    }
    let label = spec.label.unwrap_or(100);
    if label > 0x000F_FFFF {
        return Err(CompilerError::BackendError(String::from(
            "pwethnocw label exceeds 20-bit limit",
        )));
    }
    let inner = spec.innerframe.as_deref().unwrap_or(&DEFAULT_BODY[4..]);
    let shim = (label << 12) | 0x0140;
    let mut body = Vec::with_capacity(4 + inner.len() + payload_bytes.len());
    body.extend_from_slice(&shim.to_be_bytes());
    body.extend_from_slice(inner);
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
