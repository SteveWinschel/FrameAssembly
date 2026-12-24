//! PPP Vendor-Specific Network Control Protocol (`vsncp`) Layer 2 wire builder.
//!
//! Standard: 3GPP2 X.S0011 / RFC 3772.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::VsncpSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_pppoe_session_body;
use crate::error::CompilerError;

/// Default zero-modifier `vsncp` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x11, 0x00, 0x00, 0x01, 0x00, 0x09, 0x80, 0x5B, 0x01, 0x01, 0x00, 0x07, 0x01, 0x03, 0x01, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `vsncp` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_vsncp_frame(
    ctx: &WireContext<'_>,
    spec: &VsncpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == VsncpSpec::default() {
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
    let code = spec.code.unwrap_or(1);
    let ident = spec.ident.unwrap_or(1);
    let mut opts = Vec::new();
    let pdntype = spec.pdntype.unwrap_or(1);
    opts.extend_from_slice(&[0x01, 0x03, pdntype]);
    if let Some(extra) = spec.optdata.as_deref() {
        opts.extend_from_slice(extra);
    }
    let cplen = u16::try_from(4usize.saturating_add(opts.len())).map_err(|_| {
        CompilerError::BackendError(String::from("vsncp control packet exceeds 65535 bytes"))
    })?;
    let mut ppp_body = Vec::with_capacity(4 + opts.len());
    ppp_body.push(code);
    ppp_body.push(ident);
    ppp_body.extend_from_slice(&cplen.to_be_bytes());
    ppp_body.extend_from_slice(&opts);
    let mut body = wrap_pppoe_session_body(session_id, 0x805B, &ppp_body);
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
