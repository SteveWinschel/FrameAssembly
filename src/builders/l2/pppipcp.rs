//! PPP IP Control Protocol (`pppipcp`) Layer 2 wire builder.
//!
//! Standard: RFC 1332.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::PppipcpSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_pppoe_session_body;
use crate::error::CompilerError;

/// Default zero-modifier `pppipcp` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x11, 0x00, 0x00, 0x01, 0x00, 0x0C, 0x80, 0x21, 0x01, 0x01, 0x00, 0x0A, 0x03, 0x06, 0x0A, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `pppipcp` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_pppipcp_frame(
    ctx: &WireContext<'_>,
    spec: &PppipcpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == PppipcpSpec::default() {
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
    let ipaddr = spec.ipaddr.unwrap_or(core::net::Ipv4Addr::new(10, 0, 0, 1));
    opts.extend_from_slice(&[0x03, 0x06]);
    opts.extend_from_slice(&ipaddr.octets());
    if let Some(pri) = spec.pridns
        && pri != core::net::Ipv4Addr::UNSPECIFIED
    {
        opts.extend_from_slice(&[0x81, 0x06]);
        opts.extend_from_slice(&pri.octets());
    }
    if let Some(sec) = spec.secdns
        && sec != core::net::Ipv4Addr::UNSPECIFIED
    {
        opts.extend_from_slice(&[0x83, 0x06]);
        opts.extend_from_slice(&sec.octets());
    }
    if let Some(extra) = spec.optdata.as_deref() {
        opts.extend_from_slice(extra);
    }
    let cplen = u16::try_from(4usize.saturating_add(opts.len())).map_err(|_| {
        CompilerError::BackendError(String::from("pppipcp control packet exceeds 65535 bytes"))
    })?;
    let mut ppp_body = Vec::with_capacity(4 + opts.len());
    ppp_body.push(code);
    ppp_body.push(ident);
    ppp_body.extend_from_slice(&cplen.to_be_bytes());
    ppp_body.extend_from_slice(&opts);
    let mut body = wrap_pppoe_session_body(session_id, 0x8021, &ppp_body);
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
