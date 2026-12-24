//! PPP Vendor-Specific Network Protocol (`vsnp`) Layer 2 wire builder.
//!
//! Standard: 3GPP2 X.S0011 / RFC 3772.

use alloc::vec::Vec;

use crate::ast::VsnpSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_pppoe_session_body;
use crate::error::CompilerError;

/// Default zero-modifier `vsnp` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x11, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x5B, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `vsnp` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_vsnp_frame(
    ctx: &WireContext<'_>,
    spec: &VsnpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == VsnpSpec::default() {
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
    let pdnid = spec.pdnid.unwrap_or(1);
    let data = spec
        .vsnpdata
        .as_deref()
        .unwrap_or(&[0x00, 0x00, 0x00, 0x00, 0x00]);
    let mut ppp_body = Vec::with_capacity(1 + data.len());
    ppp_body.push(pdnid);
    ppp_body.extend_from_slice(data);
    let mut body = wrap_pppoe_session_body(session_id, 0x005B, &ppp_body);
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
