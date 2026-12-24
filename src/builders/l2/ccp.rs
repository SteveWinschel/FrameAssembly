//! PPP Compression Control Protocol (`ccp`) Layer 2 wire builder.
//!
//! Standard: RFC 1962.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::CcpSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_pppoe_session_body;
use crate::error::CompilerError;

/// Default zero-modifier `ccp` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x11, 0x00, 0x00, 0x01, 0x00, 0x0A, 0x80, 0xFD, 0x01, 0x01, 0x00, 0x08, 0x1A, 0x04, 0x78, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `ccp` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_ccp_frame(
    ctx: &WireContext<'_>,
    spec: &CcpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == CcpSpec::default() {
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
    let comptype = spec.comptype.unwrap_or(26);
    let opt_val = spec.optdata.as_deref().unwrap_or(&[0x78, 0x00]);
    let opt_len = u8::try_from(2usize.saturating_add(opt_val.len()))
        .map_err(|_| CompilerError::BackendError(String::from("ccp option exceeds 255 bytes")))?;
    let cplen = u16::try_from(4usize.saturating_add(usize::from(opt_len)))
        .map_err(|_| CompilerError::BackendError(String::from("ccp packet exceeds 65535 bytes")))?;
    let mut ppp_body = Vec::with_capacity(usize::from(cplen));
    ppp_body.push(code);
    ppp_body.push(ident);
    ppp_body.extend_from_slice(&cplen.to_be_bytes());
    ppp_body.push(comptype);
    ppp_body.push(opt_len);
    ppp_body.extend_from_slice(opt_val);
    let mut body = wrap_pppoe_session_body(session_id, 0x80FD, &ppp_body);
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
