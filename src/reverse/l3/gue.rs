//! Generic UDP Encapsulation (GUE) (`gue`) reverse decompiler.
//!
//! Standard: draft-ietf-intarea-gue-09 (IANA UDP 6080).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `gue` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gue(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::gue::DEFAULT_BODY;
    if payload.len() < 4 {
        return None;
    }
    let b0 = *payload.first()?;
    let version = (b0 >> 6) & 0x03;
    let ctrl = (b0 & 0x20) != 0;
    let hlen = b0 & 0x1F;
    let protoctype = *payload.get(1)?;
    let gueflags = c_be_u16(payload, 2)?;
    let ext_len = usize::from(hlen) * 4;
    let ext_end = 4usize.checked_add(ext_len)?;
    if ext_end > payload.len() {
        return None;
    }
    let ext = payload.get(4..ext_end).unwrap_or(&[]);
    let mut tokens = String::from("gue");
    push_if(&mut tokens, "version", version, 0);
    push_bool_if(&mut tokens, "ctrl", ctrl, false);
    push_if(&mut tokens, "hlen", hlen, 0);
    push_if(&mut tokens, "protoctype", protoctype, 4);
    push_if(&mut tokens, "gueflags", gueflags, 0);
    push_bytes_if(&mut tokens, "extdata", ext, &[]);
    let rest = payload.get(ext_end..).unwrap_or(&[]);
    let resid = if rest == def.get(4..).unwrap_or(&[]) {
        alloc::vec::Vec::new()
    } else {
        rest.to_vec()
    };
    Some(ProtocolDissection {
        protocol: Protocol::Gue,
        tokens,
        residual_payload: resid,
        explicit_transport: None,
    })
}
