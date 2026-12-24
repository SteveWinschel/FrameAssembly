//! PPP Van Jacobson Compressed TCP/IP (`vjc`) Layer 2 wire builder.
//!
//! Standard: RFC 1144.

use alloc::vec::Vec;

use crate::ast::VjcSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_pppoe_session_body;
use crate::error::CompilerError;

/// Default zero-modifier `vjc` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x11, 0x00, 0x00, 0x01, 0x00, 0x0A, 0x00, 0x2D, 0x08, 0x01, 0x12, 0x34, 0x00, 0x01, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `vjc` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_vjc_frame(
    ctx: &WireContext<'_>,
    spec: &VjcSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == VjcSpec::default() {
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
    let change = spec.change.unwrap_or(8);
    let conn = spec.conn.unwrap_or(1);
    let tcpcsum = spec.tcpcsum.unwrap_or(0x1234);
    let deltas = spec.deltas.as_deref().unwrap_or(&[0x00, 0x01, 0x00, 0x01]);
    let mut ppp_body = Vec::with_capacity(4 + deltas.len());
    ppp_body.push(change);
    ppp_body.push(conn);
    ppp_body.extend_from_slice(&tcpcsum.to_be_bytes());
    ppp_body.extend_from_slice(deltas);
    let mut body = wrap_pppoe_session_body(session_id, 0x002D, &ppp_body);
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
