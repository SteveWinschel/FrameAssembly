//! Signaling Compression (`sigcomp`) reverse decompiler.
//!
//! Standard: RFC 3320.

use crate::ast::Protocol;
use crate::reverse::carriers::{push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;
use alloc::vec::Vec;

/// Attempts to dissect a `sigcomp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sigcomp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 3 {
        return None;
    }
    let b0 = *payload.first()?;
    if (b0 & 0xF8) != 0xF8 {
        return None;
    }
    let tcpdelim = payload.len() >= 5 && payload.get(payload.len() - 2..) == Some(&[0xFF, 0xFF]);
    let end = if tcpdelim {
        payload.len() - 2
    } else {
        payload.len()
    };
    let tbit = (b0 & 0x04) != 0;
    let statelen = b0 & 0x03;

    let mut tokens = String::from("sigcomp");
    push_flag_if(&mut tokens, "tcpdelim", tcpdelim);
    push_flag_if(&mut tokens, "tbit", tbit);
    push_if(&mut tokens, "statelen", statelen, 0);

    let mut pos = 1usize;
    if tbit {
        let fb0 = *payload.get(pos)?;
        if (fb0 & 0x80) == 0 {
            if fb0 != 0 {
                push_bytes_if(&mut tokens, "feedback", payload.get(pos..pos + 1)?, &[]);
            }
            pos += 1;
        } else {
            let flen = usize::from(fb0 & 0x7F);
            let f_end = pos.checked_add(1)?.checked_add(flen)?;
            if f_end > end {
                return None;
            }
            let fb = payload.get(pos + 1..f_end)?;
            push_bytes_if(&mut tokens, "feedback", fb, &[]);
            pos = f_end;
        }
    }
    if statelen == 0 {
        let hi = *payload.get(pos)?;
        let lo = *payload.get(pos + 1)?;
        let codelen = (u16::from(hi) << 4) | u16::from(lo >> 4);
        let dest = lo & 0x0F;
        pos += 2;
        push_if(&mut tokens, "dest", dest, 0);
        let code_end = pos.checked_add(usize::from(codelen))?;
        if code_end > end {
            return None;
        }
        if codelen > 0 {
            push_bytes_if(&mut tokens, "bytecode", payload.get(pos..code_end)?, &[]);
        }
        pos = code_end;
        let tail = payload.get(pos..end)?;
        if !(codelen == 0 && !tbit && tail == [0x00]) {
            push_bytes_if(&mut tokens, "compmsg", tail, &[]);
        }
    } else {
        let slen = match statelen {
            1 => 6usize,
            2 => 9,
            _ => 12,
        };
        let sid = payload.get(pos..pos.checked_add(slen)?)?;
        if pos + slen > end {
            return None;
        }
        push_bytes_if(&mut tokens, "stateid", sid, &[]);
        pos += slen;
        push_bytes_if(&mut tokens, "compmsg", payload.get(pos..end)?, &[]);
    }
    Some(ProtocolDissection {
        protocol: Protocol::Sigcomp,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
