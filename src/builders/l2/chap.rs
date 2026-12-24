//! PPP Challenge Handshake Authentication Protocol (`chap`) Layer 2 wire builder.
//!
//! Standard: RFC 1994.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::ChapSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_pppoe_session_body;
use crate::error::CompilerError;

/// Default zero-modifier `chap` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x11, 0x00, 0x00, 0x01, 0x00, 0x13, 0xC2, 0x23, 0x01, 0x01, 0x00, 0x11, 0x08, 0x01, 0x02, 0x03,
    0x04, 0x05, 0x06, 0x07, 0x08, 0x70, 0x65, 0x65, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `chap` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_chap_frame(
    ctx: &WireContext<'_>,
    spec: &ChapSpec<'_>,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == ChapSpec::default() {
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
    if matches!(code, 1 | 2) {
        let val = spec
            .value
            .as_deref()
            .unwrap_or(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
        let vlen = u8::try_from(val.len()).map_err(|_| {
            CompilerError::BackendError(String::from("chap value exceeds 255 bytes"))
        })?;
        let peername = spec.peername.unwrap_or("peer").as_bytes();
        data.push(vlen);
        data.extend_from_slice(val);
        data.extend_from_slice(peername);
    } else if let Some(msg) = spec.message {
        data.extend_from_slice(msg.as_bytes());
    }
    let cplen = u16::try_from(4usize.saturating_add(data.len())).map_err(|_| {
        CompilerError::BackendError(String::from("chap packet exceeds 65535 bytes"))
    })?;
    let mut ppp_body = Vec::with_capacity(usize::from(cplen));
    ppp_body.push(code);
    ppp_body.push(ident);
    ppp_body.extend_from_slice(&cplen.to_be_bytes());
    ppp_body.extend_from_slice(&data);
    let mut body = wrap_pppoe_session_body(session_id, 0xC223, &ppp_body);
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
