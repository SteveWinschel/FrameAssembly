//! PPP Bridging Control Protocol Bridged PDU (`bcpbpdu`) Layer 2 wire builder.
//!
//! Standard: RFC 3518.

use alloc::vec::Vec;

use crate::ast::BcpbpduSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_pppoe_session_body;
use crate::error::CompilerError;

/// Default zero-modifier `bcpbpdu` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x11, 0x00, 0x00, 0x01, 0x00, 0x40, 0x00, 0x31, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02,
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x45, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00,
    0x40, 0x3B, 0xF4, 0xA8, 0xC0, 0x00, 0x02, 0x01, 0xC0, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `bcpbpdu` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_bcpbpdu_frame(
    ctx: &WireContext<'_>,
    spec: &BcpbpduSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == BcpbpduSpec::default() {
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
    let bcpflags = spec.bcpflags.unwrap_or(0);
    let mactype = spec.mactype.unwrap_or(1);
    let inner = spec.innerhex.as_deref().unwrap_or(&DEFAULT_BODY[10..]);
    let mut ppp_body = Vec::with_capacity(2 + inner.len());
    ppp_body.push(bcpflags);
    ppp_body.push(mactype);
    ppp_body.extend_from_slice(inner);
    let mut body = wrap_pppoe_session_body(session_id, 0x0031, &ppp_body);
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
