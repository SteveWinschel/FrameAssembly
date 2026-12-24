//! Emerson Control Techniques ECMP (`ecmp`) reverse decompiler.
//!
//! Standard: Emerson / Control Techniques ECMP (TCP/UDP 6160).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bool_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `ecmp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ecmp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let linknum = *payload.first()? & 0x7f;
    let has_addr_ext = *payload.get(3)? == 1;
    let dstscheme = *payload.get(4)?;
    let srcscheme = *payload.get(5)?;
    let txid = *payload.get(6)?;
    let resp_word = c_be_u16(payload, 7)?;
    let chunks = (resp_word >> 12) as u8;
    let maxresp = resp_word & 0x0fff;
    let cmd_byte = *payload.get(9)?;
    let isresponse = (cmd_byte & 0x80) != 0;
    let command = cmd_byte & 0x7f;
    let option = *payload.get(10)?;
    let attrcount = *payload.get(11)?;

    let mut tokens = String::from("ecmp");
    push_if(&mut tokens, "dstscheme", dstscheme, 0);
    push_if(&mut tokens, "srcscheme", srcscheme, 0);
    push_if(&mut tokens, "txid", txid, 0);
    push_if(&mut tokens, "chunks", chunks, 0);
    push_if(&mut tokens, "maxresp", maxresp, 0);
    push_if(&mut tokens, "command", command, 0);
    push_bool_if(&mut tokens, "isresponse", isresponse, false);
    push_if(&mut tokens, "option", option, 0);
    push_if(&mut tokens, "attrcount", attrcount, 0);

    let end = if has_addr_ext && payload.len() >= 17 {
        let menu = c_be_u16(payload, 12)?;
        let param = c_be_u16(payload, 14)?;
        let slot = *payload.get(16)?;
        push_if(&mut tokens, "menu", menu, 0);
        push_if(&mut tokens, "param", param, 0);
        push_if(&mut tokens, "slot", slot, 0);
        17usize
    } else {
        12usize
    };

    push_if(&mut tokens, "linknum", linknum, 0);
    let residual = payload.get(end..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Ecmp, tokens, residual))
}
