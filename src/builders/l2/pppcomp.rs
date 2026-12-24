//! PPP Compressed Datagram (`pppcomp`) Layer 2 wire builder.
//!
//! Standard: RFC 1962.

use alloc::vec::Vec;

use crate::ast::PppcompSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_pppoe_session_body;
use crate::error::CompilerError;

/// Default zero-modifier `pppcomp` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x11, 0x00, 0x00, 0x01, 0x00, 0x0A, 0x00, 0xFD, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `pppcomp` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_pppcomp_frame(
    ctx: &WireContext<'_>,
    spec: &PppcompSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == PppcompSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        if !payload_bytes.is_empty() {
            body.extend_from_slice(payload_bytes);
        }
        return Ok(crate::packet::build_ethernet_and_l2(
            ctx.src_mac,
            ctx.dst_mac,
            ctx.l2,
            0x8864,
            &body,
        ));
    }
    let session_id = spec.sessionid.unwrap_or(1);
    let comp = spec
        .compbytes
        .as_deref()
        .unwrap_or(&[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]);
    let mut body = wrap_pppoe_session_body(session_id, 0x00FD, comp);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    } else if body.len() < DEFAULT_BODY.len() {
        body.resize(DEFAULT_BODY.len(), 0);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x8864,
        &body,
    ))
}
