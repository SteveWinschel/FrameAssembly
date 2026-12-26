//! Raw Frame Relay over Ethernet (0x6559) (`rawfr`) Layer 2 wire builder.
//!
//! Standard: RFC 1701 / ITU-T Q.922 (EtherType 0x6559).

use alloc::vec::Vec;

use crate::ast::RawfrSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `rawfr` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x08, 0x41, 0x03, 0xCC, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `rawfr` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_rawfr_frame(
    ctx: &WireContext<'_>,
    spec: &RawfrSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(dlci) = spec.dlci {
        let dlci10 = dlci & 0x03FF;
        body[0] = (u8::try_from(dlci10 >> 4).unwrap_or(0) << 2) | (body[0] & 0x03);
        body[1] = (u8::try_from(dlci10 & 0x0F).unwrap_or(0) << 4) | (body[1] & 0x0F);
    }
    if let Some(fecn) = spec.fecn {
        body[1] = (body[1] & !0x08) | (u8::from(fecn) << 3);
    }
    if let Some(becn) = spec.becn {
        body[1] = (body[1] & !0x04) | (u8::from(becn) << 2);
    }
    if let Some(nlpid) = spec.frnlpid {
        body[3] = nlpid;
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x6559,
        &body,
    ))
}
