//! PPP Single-Link CCP in Multilink (`slccp`) Layer 2 wire builder.
//!
//! Standard: RFC 1962 / IANA PPP.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::SlccpSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_pppoe_session_body;
use crate::error::CompilerError;

/// Default zero-modifier `slccp` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x11, 0x00, 0x00, 0x01, 0x00, 0x06, 0x80, 0xFB, 0x01, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `slccp` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_slccp_frame(
    ctx: &WireContext<'_>,
    spec: &SlccpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == SlccpSpec::default() {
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
    if spec.opttype.is_some() || spec.optdata.is_some() {
        let opt_type = spec.opttype.unwrap_or(1);
        let opt_val = spec.optdata.as_deref().unwrap_or(&[]);
        let opt_len = u8::try_from(2usize.saturating_add(opt_val.len())).map_err(|_| {
            CompilerError::BackendError(String::from("slccp option exceeds 255 bytes"))
        })?;
        opts.push(opt_type);
        opts.push(opt_len);
        opts.extend_from_slice(opt_val);
    }
    let auto_len = u16::try_from(4usize.saturating_add(opts.len())).map_err(|_| {
        CompilerError::BackendError(String::from("slccp control packet exceeds 65535 bytes"))
    })?;
    let cplen = spec.cplen.unwrap_or(auto_len);
    let mut ppp_body = Vec::with_capacity(4 + opts.len());
    ppp_body.push(code);
    ppp_body.push(ident);
    ppp_body.extend_from_slice(&cplen.to_be_bytes());
    ppp_body.extend_from_slice(&opts);
    let mut body = wrap_pppoe_session_body(session_id, 0x80FB, &ppp_body);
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
