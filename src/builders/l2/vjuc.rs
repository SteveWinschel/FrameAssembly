//! PPP Van Jacobson Uncompressed TCP/IP (`vjuc`) Layer 2 wire builder.
//!
//! Standard: RFC 1144.

use alloc::vec::Vec;

use crate::ast::VjucSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_pppoe_session_body;
use crate::error::CompilerError;

/// Default zero-modifier `vjuc` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x11, 0x00, 0x00, 0x01, 0x00, 0x2A, 0x00, 0x2F, 0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00,
    0x40, 0x00, 0x64, 0x06, 0x0A, 0x00, 0x00, 0x01, 0x0A, 0x00, 0x00, 0x02, 0x30, 0x39, 0x00, 0x50,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x50, 0x18, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `vjuc` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_vjuc_frame(
    ctx: &WireContext<'_>,
    spec: &VjucSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == VjucSpec::default() {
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
    let mut ppp_body = spec
        .hdrhex
        .as_deref()
        .unwrap_or(&DEFAULT_BODY[8..48])
        .to_vec();
    if let Some(conn) = spec.conn
        && let Some(slot) = ppp_body.get_mut(9)
    {
        *slot = conn;
    }
    let mut body = wrap_pppoe_session_body(session_id, 0x002F, &ppp_body);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    } else if body.len() < 46 {
        body.resize(46, 0);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x8864,
        &body,
    ))
}
