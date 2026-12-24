//! PPP Link Quality Report (`lqr`) Layer 2 wire builder.
//!
//! Standard: RFC 1989.

use alloc::vec::Vec;

use crate::ast::LqrSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_pppoe_session_body;
use crate::error::CompilerError;

/// Default zero-modifier `lqr` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x11, 0x00, 0x00, 0x01, 0x00, 0x32, 0xC0, 0x25, 0x12, 0x34, 0x56, 0x78, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x01, 0xF4, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x03, 0xE8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x03, 0xE8,
];

/// Builds a `lqr` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_lqr_frame(
    ctx: &WireContext<'_>,
    spec: &LqrSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == LqrSpec::default() {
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
    let mut ppp_body = DEFAULT_BODY[8..56].to_vec();
    let pairs: [(usize, Option<u32>); 11] = [
        (0, spec.magicnum),
        (4, spec.lastoutlqrs),
        (8, spec.lastoutpkts),
        (12, spec.lastoutocts),
        (16, spec.peerinlqrs),
        (20, spec.peerinpkts),
        (24, spec.peerindisc),
        (28, spec.peerinerrs),
        (32, spec.peerinocts),
        (40, spec.peeroutpkts),
        (44, spec.peeroutocts),
    ];
    for (off, val) in pairs {
        if let Some(v) = val {
            ppp_body[off..off + 4].copy_from_slice(&v.to_be_bytes());
        }
    }
    let mut body = wrap_pppoe_session_body(session_id, 0xC025, &ppp_body);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x8864,
        &body,
    ))
}
