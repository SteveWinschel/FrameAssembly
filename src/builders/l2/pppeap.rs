//! EAP over PPP (`pppeap`) Layer 2 wire builder.
//!
//! Standard: RFC 3748.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::PppeapSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_pppoe_session_body;
use crate::error::CompilerError;

/// Default zero-modifier `pppeap` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x11, 0x00, 0x00, 0x01, 0x00, 0x07, 0xC2, 0x27, 0x01, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `pppeap` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_pppeap_frame(
    ctx: &WireContext<'_>,
    spec: &PppeapSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == PppeapSpec::default() {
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
    if matches!(code, 1 | 2) || spec.eaptype.is_some() || spec.typedata.is_some() {
        data.push(spec.eaptype.unwrap_or(1));
        if let Some(td) = spec.typedata.as_deref() {
            data.extend_from_slice(td);
        }
    }
    let cplen = u16::try_from(4usize.saturating_add(data.len())).map_err(|_| {
        CompilerError::BackendError(String::from("pppeap packet exceeds 65535 bytes"))
    })?;
    let mut ppp_body = Vec::with_capacity(usize::from(cplen));
    ppp_body.push(code);
    ppp_body.push(ident);
    ppp_body.extend_from_slice(&cplen.to_be_bytes());
    ppp_body.extend_from_slice(&data);
    let mut body = wrap_pppoe_session_body(session_id, 0xC227, &ppp_body);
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
