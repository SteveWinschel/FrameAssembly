//! QuakeWorld Game Protocol (`quakeworld`) reverse decompiler.
//!
//! Standard: id Software QuakeWorld UDP Protocol (UDP 27500).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, c_le_u32, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `quakeworld` UDP payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_quakeworld(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 5 {
        return None;
    }
    let mut tokens = String::from("quakeworld");
    if payload.get(..4) == Some(&[0xff, 0xff, 0xff, 0xff]) {
        let svc = *payload.get(4)?;
        let rest = payload.get(5..)?;
        let nul = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        let text = core::str::from_utf8(rest.get(..nul)?).ok()?;
        push_if(&mut tokens, "svcbyte", svc, b'q');
        if let Some((cmd, ui)) = text.split_once(' ') {
            push_str_if(&mut tokens, "cmdtext", cmd, "");
            push_str_if(&mut tokens, "userinfo", ui, "");
        } else {
            push_str_if(&mut tokens, "cmdtext", text, "");
        }
        let consumed = (5 + nul + usize::from(nul < rest.len())).min(payload.len());
        push_bytes_if(&mut tokens, "bodyhex", payload.get(consumed..)?, &[]);
        return Some(ProtocolDissection {
            protocol: Protocol::Quakeworld,
            tokens,
            residual_payload: alloc::vec::Vec::new(),
            explicit_transport: None,
        });
    }

    if payload.len() < 10 {
        return None;
    }
    let seq_raw = c_le_u32(payload, 0)?;
    let ack_raw = c_le_u32(payload, 4)?;
    let qport = c_le_u16(payload, 8)?;
    let qrel = (seq_raw & 0x8000_0000) != 0;
    let qackrel = (ack_raw & 0x8000_0000) != 0;
    push_if(&mut tokens, "qseq", seq_raw & 0x7fff_ffff, 1);
    push_flag_if(&mut tokens, "qrel", qrel);
    push_if(&mut tokens, "qack", ack_raw & 0x7fff_ffff, 0);
    push_flag_if(&mut tokens, "qackrel", qackrel);
    push_if(&mut tokens, "qport", qport, 12_345);
    push_bytes_if(&mut tokens, "bodyhex", payload.get(10..)?, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Quakeworld,
        tokens,
        residual_payload: alloc::vec::Vec::new(),
        explicit_transport: None,
    })
}
