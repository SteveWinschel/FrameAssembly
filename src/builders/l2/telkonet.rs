//! Telkonet Powerline Protocol (0x88A1) (`telkonet`) Layer 2 wire builder.
//!
//! Standard: Telkonet Powerline Communications (EtherType 0x88A1).

use alloc::vec::Vec;

use crate::ast::TelkonetSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `telkonet` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `telkonet` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_telkonet_frame(
    ctx: &WireContext<'_>,
    spec: &TelkonetSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = if let Some(tkdata) = &spec.tkdata {
        let mut buf = Vec::with_capacity(1 + tkdata.len() + payload_bytes.len());
        buf.push(spec.tktype.unwrap_or(DEFAULT_BODY[0]));
        buf.extend_from_slice(tkdata);
        buf
    } else {
        let mut buf = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        buf.extend_from_slice(DEFAULT_BODY);
        if let Some(tktype) = spec.tktype {
            buf[0] = tktype;
        }
        buf
    };
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x88A1,
        &body,
    ))
}
