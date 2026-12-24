//! PPP Password Authentication Protocol (`pap`) Layer 2 wire builder.
//!
//! Standard: RFC 1334 §2.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::PapSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_pppoe_session_body;
use crate::error::CompilerError;

/// Default zero-modifier `pap` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x11, 0x00, 0x00, 0x01, 0x00, 0x10, 0xC0, 0x23, 0x01, 0x01, 0x00, 0x0E, 0x04, 0x75, 0x73, 0x65,
    0x72, 0x04, 0x70, 0x61, 0x73, 0x73, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `pap` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_pap_frame(
    ctx: &WireContext<'_>,
    spec: &PapSpec<'_>,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == PapSpec::default() {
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
    let mut data = Vec::new();
    if code == 1 {
        let peerid = spec.peerid.unwrap_or("user").as_bytes();
        let password = spec.password.unwrap_or("pass").as_bytes();
        let ulen = u8::try_from(peerid.len()).map_err(|_| {
            CompilerError::BackendError(String::from("pap peerid exceeds 255 bytes"))
        })?;
        let plen = u8::try_from(password.len()).map_err(|_| {
            CompilerError::BackendError(String::from("pap password exceeds 255 bytes"))
        })?;
        data.push(ulen);
        data.extend_from_slice(peerid);
        data.push(plen);
        data.extend_from_slice(password);
    } else {
        let msg = spec.message.unwrap_or("").as_bytes();
        let mlen = u8::try_from(msg.len()).map_err(|_| {
            CompilerError::BackendError(String::from("pap message exceeds 255 bytes"))
        })?;
        data.push(mlen);
        data.extend_from_slice(msg);
    }
    let cplen = u16::try_from(4usize.saturating_add(data.len()))
        .map_err(|_| CompilerError::BackendError(String::from("pap packet exceeds 65535 bytes")))?;
    let mut ppp_body = Vec::with_capacity(usize::from(cplen));
    ppp_body.push(code);
    ppp_body.push(ident);
    ppp_body.extend_from_slice(&cplen.to_be_bytes());
    ppp_body.extend_from_slice(&data);
    let mut body = wrap_pppoe_session_body(session_id, 0xC023, &ppp_body);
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
