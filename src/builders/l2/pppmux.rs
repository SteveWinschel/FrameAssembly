//! PPP Multiplexing (`pppmux`) Layer 2 wire builder.
//!
//! Standard: RFC 3153.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::PppmuxSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_pppoe_session_body;
use crate::error::CompilerError;

/// Default zero-modifier `pppmux` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x11, 0x00, 0x00, 0x01, 0x00, 0x09, 0x00, 0x59, 0x86, 0x80, 0x21, 0x01, 0x01, 0x00, 0x04, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `pppmux` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_pppmux_frame(
    ctx: &WireContext<'_>,
    spec: &PppmuxSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == PppmuxSpec::default() {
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
    let pff = spec.pff.unwrap_or(true);
    let subpid = spec.subpid.unwrap_or(0x8021);
    let subdata = spec.subdata.as_deref().unwrap_or(&[0x01, 0x01, 0x00, 0x04]);
    let sub_len = subdata.len().saturating_add(if pff { 2 } else { 0 });
    let lxt = match spec.lxt {
        Some(false) if sub_len > 63 => {
            return Err(CompilerError::BackendError(String::from(
                "pppmux sub-frame exceeds 63 bytes without lxt",
            )));
        }
        Some(flag) => flag,
        None => sub_len > 63,
    };
    if sub_len > 0x3FFF {
        return Err(CompilerError::BackendError(String::from(
            "pppmux sub-frame exceeds 14-bit length limit",
        )));
    }
    let pff_bit = if pff { 0x80u8 } else { 0x00u8 };
    let mut ppp_body = Vec::with_capacity(2 + sub_len);
    if lxt {
        let len_u16 = u16::try_from(sub_len)
            .map_err(|_| CompilerError::BackendError(String::from("pppmux sub-frame overflow")))?;
        ppp_body.push(pff_bit | 0x40 | ((len_u16 >> 8) as u8 & 0x3F));
        ppp_body.push((len_u16 & 0xFF) as u8);
    } else {
        let len_u8 = u8::try_from(sub_len)
            .map_err(|_| CompilerError::BackendError(String::from("pppmux sub-frame overflow")))?;
        ppp_body.push(pff_bit | (len_u8 & 0x3F));
    }
    if pff {
        ppp_body.extend_from_slice(&subpid.to_be_bytes());
    }
    ppp_body.extend_from_slice(subdata);
    let mut body = wrap_pppoe_session_body(session_id, 0x0059, &ppp_body);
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
