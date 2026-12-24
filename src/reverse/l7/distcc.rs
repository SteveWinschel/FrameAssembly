//! distcc Distributed Compiler Protocol (`distcc`) reverse decompiler.
//!
//! Standard: distcc Wire Protocol v1-v3 (IANA TCP 3632).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Reads one 4-byte token and 8-hex-digit value at `pos`, returning `(tok, val, pos+12)`.
fn read_tok_hdr(payload: &[u8], pos: usize) -> Option<(&[u8], u32, usize)> {
    let tok = payload.get(pos..pos.checked_add(4)?)?;
    let hex = core::str::from_utf8(payload.get(pos + 4..pos.checked_add(12)?)?).ok()?;
    let val = u32::from_str_radix(hex, 16).ok()?;
    Some((tok, val, pos.checked_add(12)?))
}

/// Attempts to dissect a `distcc` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_distcc(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let (first_tok, distver, mut pos) = read_tok_hdr(payload, 0)?;
    let response = match first_tok {
        b"DIST" => false,
        b"DONE" => true,
        _ => return None,
    };

    let mut cdir = "/tmp";
    let mut argc = 0u32;
    let mut args: Vec<&str> = Vec::new();
    let mut doti = "abcd";
    let mut status = 0u32;
    let mut serr = "";
    let mut sout = "";
    let mut doto: &[u8] = &[];

    while pos + 12 <= payload.len() {
        let Some((tok, val, next)) = read_tok_hdr(payload, pos) else {
            break;
        };
        match tok {
            b"CDIR" | b"ARGV" | b"DOTI" | b"SERR" | b"SOUT" | b"DOTO" => {
                let len = usize::try_from(val).ok()?;
                let end = next.checked_add(len)?;
                let data = payload.get(next..end)?;
                match tok {
                    b"CDIR" => cdir = core::str::from_utf8(data).ok()?,
                    b"ARGV" => args.push(core::str::from_utf8(data).ok()?),
                    b"DOTI" => doti = core::str::from_utf8(data).ok()?,
                    b"SERR" => serr = core::str::from_utf8(data).ok()?,
                    b"SOUT" => sout = core::str::from_utf8(data).ok()?,
                    b"DOTO" => doto = data,
                    _ => {}
                }
                pos = end;
            }
            b"ARGC" => {
                argc = val;
                pos = next;
            }
            b"STAT" => {
                status = val;
                pos = next;
            }
            _ => break,
        }
    }

    let mut tokens = String::from("distcc");
    push_if(&mut tokens, "distver", distver, 1);
    if response {
        push_flag_if(&mut tokens, "response", true);
        push_if(&mut tokens, "status", status, 0);
        push_str_if(&mut tokens, "serr", serr, "");
        push_str_if(&mut tokens, "sout", sout, "");
        push_bytes_if(&mut tokens, "doto", doto, &[]);
    } else {
        push_str_if(&mut tokens, "cdir", cdir, "/tmp");
        let argv0 = args.first().copied().unwrap_or("gcc");
        let arg1 = args.get(1).copied().unwrap_or("");
        let arg2 = args.get(2).copied().unwrap_or("");
        let inferred_argc = 1u32 + u32::from(!arg1.is_empty()) + u32::from(!arg2.is_empty());
        if argc != inferred_argc {
            push_if(&mut tokens, "argc", argc, 1);
        }
        push_str_if(&mut tokens, "argv", argv0, "gcc");
        push_str_if(&mut tokens, "arg1", arg1, "");
        push_str_if(&mut tokens, "arg2", arg2, "");
        push_str_if(&mut tokens, "doti", doti, "abcd");
    }

    Some(ProtocolDissection {
        protocol: Protocol::Distcc,
        tokens,
        residual_payload: payload.get(pos..)?.to_vec(),
        explicit_transport: None,
    })
}
