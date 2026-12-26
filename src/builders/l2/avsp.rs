//! Arista Vendor Specific Protocol (`avsp`) Layer 2 wire builder.
//!
//! Standard: Arista Metamako / EOS AVSP Timestamping Trailer/Header (EtherType 0xD28B).

use alloc::vec::Vec;

use crate::ast::AvspSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `avsp` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds an `avsp` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_avsp_frame(
    ctx: &WireContext<'_>,
    spec: &AvspSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(v) = spec.subtype {
        body[0..2].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.tsver {
        body[2] = v;
    }
    if let Some(v) = spec.tai {
        body[3] = v & 0x01;
    }
    if let Some(v) = spec.sec {
        body[4..12].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.nsec {
        body[12..16].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.deviceid {
        body[16..20].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.portid {
        body[20..22].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(hw) = &spec.hwinfo {
        let len = hw.len().min(24);
        body[22..22 + len].copy_from_slice(&hw[..len]);
        if hw.len() > 24 {
            body.extend_from_slice(&hw[24..hw.len().min(64)]);
        }
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0xD28B,
        &body,
    ))
}
