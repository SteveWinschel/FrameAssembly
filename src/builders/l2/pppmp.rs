//! PPP Multilink Protocol (`pppmp`) Layer 2 wire builder.
//!
//! Standard: RFC 1990.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::PppmpSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_pppoe_session_body;
use crate::error::CompilerError;

/// Default zero-modifier `pppmp` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x11, 0x00, 0x00, 0x01, 0x00, 0x0C, 0x00, 0x3D, 0xC0, 0x00, 0x00, 0x01, 0x80, 0x21, 0x01, 0x01,
    0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `pppmp` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_pppmp_frame(
    ctx: &WireContext<'_>,
    spec: &PppmpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == PppmpSpec::default() {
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
    let fragflags = spec.fragflags.unwrap_or(0xC0);
    let mpseq = spec.mpseq.unwrap_or(1);
    if mpseq > 0x00FF_FFFF {
        return Err(CompilerError::BackendError(String::from(
            "pppmp mpseq exceeds 24-bit limit",
        )));
    }
    let innerpid = spec.innerpid.unwrap_or(0x8021);
    let fragdata = spec
        .fragdata
        .as_deref()
        .unwrap_or(&[0x01, 0x01, 0x00, 0x04]);
    let seq_be = mpseq.to_be_bytes();
    let mut ppp_body = Vec::with_capacity(6 + fragdata.len());
    ppp_body.push(fragflags);
    ppp_body.extend_from_slice(&seq_be[1..4]);
    ppp_body.extend_from_slice(&innerpid.to_be_bytes());
    ppp_body.extend_from_slice(fragdata);
    let mut body = wrap_pppoe_session_body(session_id, 0x003D, &ppp_body);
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
