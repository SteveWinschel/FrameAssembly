//! Quake II Game Protocol (`quake2`) reverse decompiler.
//!
//! Standard: id Software Quake II UDP Protocol (UDP 27910).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, c_le_u32, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `quake2` UDP payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_quake2(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 5 {
        return None;
    }
    let mut tokens = String::from("quake2");
    if payload.get(..4) == Some(&[0xff, 0xff, 0xff, 0xff]) {
        let rest = payload.get(4..)?;
        let nl = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
        let line = core::str::from_utf8(rest.get(..nl)?).ok()?;
        let mut parts = line.splitn(3, ' ');
        let cmd = parts.next().unwrap_or("status");
        push_str_if(&mut tokens, "cmdtext", cmd, "status");
        if let Some(p2) = parts.next() {
            if let Ok(ch) = p2.parse::<u32>() {
                push_if(&mut tokens, "challenge", ch, 0);
                if let Some(ui) = parts.next() {
                    push_str_if(&mut tokens, "userinfo", ui, "");
                }
            } else {
                let ui = match parts.next() {
                    Some(p3) => alloc::format!("{p2} {p3}"),
                    None => String::from(p2),
                };
                push_str_if(&mut tokens, "userinfo", &ui, "");
            }
        }
        let consumed = (4 + nl + usize::from(nl < rest.len())).min(payload.len());
        push_bytes_if(&mut tokens, "bodyhex", payload.get(consumed..)?, &[]);
        return Some(ProtocolDissection {
            protocol: Protocol::Quake2,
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
        protocol: Protocol::Quake2,
        tokens,
        residual_payload: alloc::vec::Vec::new(),
        explicit_transport: None,
    })
}
