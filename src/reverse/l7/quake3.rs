//! Quake III Arena Game Protocol (`quake3`) reverse decompiler.
//!
//! Standard: id Software Quake III Arena UDP Protocol (UDP 27960 / 27950).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, c_le_u32, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `quake3` UDP payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_quake3(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    let mut tokens = String::from("quake3");
    if payload.get(..4) == Some(&[0xff, 0xff, 0xff, 0xff]) {
        let (marker, start) = if payload.get(4) == Some(&0x02) {
            (2u8, 5usize)
        } else {
            (0u8, 4usize)
        };
        let rest = payload.get(start..)?;
        let end_rel = rest
            .windows(2)
            .position(|w| w == b"\n\0")
            .unwrap_or(rest.len());
        let line = core::str::from_utf8(rest.get(..end_rel)?).ok()?;
        push_if(&mut tokens, "q3marker", marker, 2);
        if let Some((cmd, ui)) = line.split_once(' ') {
            push_str_if(&mut tokens, "cmdtext", cmd, "getstatus");
            push_str_if(&mut tokens, "userinfo", ui, "");
        } else {
            push_str_if(&mut tokens, "cmdtext", line, "getstatus");
        }
        let consumed =
            (start + end_rel + if end_rel < rest.len() { 2 } else { 0 }).min(payload.len());
        push_bytes_if(&mut tokens, "bodyhex", payload.get(consumed..)?, &[]);
        return Some(ProtocolDissection {
            protocol: Protocol::Quake3,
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
        protocol: Protocol::Quake3,
        tokens,
        residual_payload: alloc::vec::Vec::new(),
        explicit_transport: None,
    })
}
