//! PPP Link Control Protocol (`lcp`) Layer 2 wire builder.
//!
//! Standard: RFC 1661.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::LcpSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_pppoe_session_body;
use crate::error::CompilerError;

/// Default zero-modifier `lcp` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x11, 0x00, 0x00, 0x01, 0x00, 0x0A, 0xC0, 0x21, 0x01, 0x01, 0x00, 0x08, 0x01, 0x04, 0x05, 0xD4,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `lcp` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_lcp_frame(
    ctx: &WireContext<'_>,
    spec: &LcpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == LcpSpec::default() {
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
    let mru = spec.mru.unwrap_or(1492);
    opts.extend_from_slice(&[0x01, 0x04]);
    opts.extend_from_slice(&mru.to_be_bytes());
    if let Some(magic) = spec.magicnum
        && magic != 0
    {
        opts.extend_from_slice(&[0x05, 0x06]);
        opts.extend_from_slice(&magic.to_be_bytes());
    }
    if let Some(auth) = spec.authproto
        && auth != 0
    {
        opts.extend_from_slice(&[0x03, 0x04]);
        opts.extend_from_slice(&auth.to_be_bytes());
    }
    if let Some(extra) = spec.optdata.as_deref() {
        opts.extend_from_slice(extra);
    }
    let cplen = u16::try_from(4usize.saturating_add(opts.len())).map_err(|_| {
        CompilerError::BackendError(String::from("lcp control packet exceeds 65535 bytes"))
    })?;
    let mut ppp_body = Vec::with_capacity(4 + opts.len());
    ppp_body.push(code);
    ppp_body.push(ident);
    ppp_body.extend_from_slice(&cplen.to_be_bytes());
    ppp_body.extend_from_slice(&opts);
    let mut body = wrap_pppoe_session_body(session_id, 0xC021, &ppp_body);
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
