//! PPP Encryption Control Protocol (`ecpppp`) Layer 2 wire builder.
//!
//! Standard: RFC 1968.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::EcppppSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_pppoe_session_body;
use crate::error::CompilerError;

/// Default zero-modifier `ecpppp` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x11, 0x00, 0x00, 0x01, 0x00, 0x0C, 0x80, 0x53, 0x01, 0x01, 0x00, 0x0A, 0x01, 0x06, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `ecpppp` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_ecpppp_frame(
    ctx: &WireContext<'_>,
    spec: &EcppppSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == EcppppSpec::default() {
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
        let opt_val = spec.optdata.as_deref().unwrap_or(&[0x00, 0x00, 0x00, 0x01]);
        let opt_len = u8::try_from(2usize.saturating_add(opt_val.len())).map_err(|_| {
            CompilerError::BackendError(String::from("ecpppp option exceeds 255 bytes"))
        })?;
        opts.push(opt_type);
        opts.push(opt_len);
        opts.extend_from_slice(opt_val);
    } else {
        opts.extend_from_slice(&[0x01, 0x06, 0x00, 0x00, 0x00, 0x01]);
    }
    let auto_len = u16::try_from(4usize.saturating_add(opts.len())).map_err(|_| {
        CompilerError::BackendError(String::from("ecpppp control packet exceeds 65535 bytes"))
    })?;
    let cplen = spec.cplen.unwrap_or(auto_len);
    let mut ppp_body = Vec::with_capacity(4 + opts.len());
    ppp_body.push(code);
    ppp_body.push(ident);
    ppp_body.extend_from_slice(&cplen.to_be_bytes());
    ppp_body.extend_from_slice(&opts);
    let mut body = wrap_pppoe_session_body(session_id, 0x8053, &ppp_body);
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
