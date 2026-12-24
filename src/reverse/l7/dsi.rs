//! Apple Data Stream Interface (DSI) (`dsi`) reverse decompiler.
//!
//! Standard: Apple Filing Protocol Reference — DSI Framing (TCP 548).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `dsi` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dsi(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let dsiflags = *payload.first()?;
    let dsicmd = *payload.get(1)?;
    if dsiflags > 1 || !matches!(dsicmd, 1 | 3 | 4 | 5 | 8) {
        return None;
    }
    let reqid = c_be_u16(payload, 2)?;
    let erroff = c_be_u32(payload, 4)?;
    let totallen = usize::try_from(c_be_u32(payload, 8)?).ok()?;
    let reserved = c_be_u32(payload, 12)?;
    let end = 16usize.checked_add(totallen)?;
    let mut body = payload.get(16..end)?;

    let mut serverquantum = 0u32;
    let mut attnquantum = 0u32;
    while body.len() >= 6
        && matches!(body.first(), Some(&0x00) | Some(&0x01))
        && body.get(1) == Some(&0x04)
    {
        let opt = *body.first()?;
        let val = c_be_u32(body, 2)?;
        if opt == 0x00 && serverquantum == 0 {
            serverquantum = val;
        } else if opt == 0x01 && attnquantum == 0 {
            attnquantum = val;
        } else {
            break;
        }
        body = body.get(6..)?;
    }

    let mut tokens = String::from("dsi");
    push_if(&mut tokens, "dsiflags", dsiflags, 0);
    push_if(&mut tokens, "dsicmd", dsicmd, 3);
    push_if(&mut tokens, "reqid", reqid, 1);
    push_if(&mut tokens, "erroff", erroff, 0);
    push_if(&mut tokens, "reserved", reserved, 0);
    push_if(&mut tokens, "serverquantum", serverquantum, 0);
    push_if(&mut tokens, "attnquantum", attnquantum, 0);
    if !body.is_empty() {
        if body.iter().all(|&b| b == 0) && serverquantum == 0 && attnquantum == 0 {
            push_if(&mut tokens, "totallen", totallen as u32, 0);
        } else {
            push_bytes_if(&mut tokens, "bodyhex", body, &[]);
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::Dsi,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
