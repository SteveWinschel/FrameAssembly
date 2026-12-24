//! GPRS Network Service (`gprsns`) reverse decompiler.
//!
//! Standard: 3GPP TS 48.016.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;
use core::fmt::Write as _;

/// Attempts to dissect a `gprsns` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gprsns(payload: &[u8]) -> Option<ProtocolDissection> {
    let pdutype = *payload.first()?;
    let mut tokens = String::from("gprsns");
    match pdutype {
        0x00 => {}
        0x02 => push_flag_if(&mut tokens, "nsreset", true),
        0x03 => push_flag_if(&mut tokens, "nsresetack", true),
        0x04 => push_flag_if(&mut tokens, "nsblock", true),
        0x05 => push_flag_if(&mut tokens, "nsblockack", true),
        0x06 => push_flag_if(&mut tokens, "nsunblock", true),
        0x07 => push_flag_if(&mut tokens, "nsunblockack", true),
        0x08 => push_flag_if(&mut tokens, "nsstatus", true),
        0x0A => push_flag_if(&mut tokens, "nsalive", true),
        0x0B => push_flag_if(&mut tokens, "nsaliveack", true),
        other => push_if(&mut tokens, "pdutype", other, 0x00),
    }
    let mut pos = 1usize;
    if pdutype == 0x00 {
        if payload.len() < 12 {
            return None;
        }
        let sductrl = *payload.get(1)?;
        let bvci = c_be_u16(payload, 2)?;
        if payload.get(4..7) != Some(&[0x22, 0x04, 0x82])
            || c_be_u16(payload, 7)? != bvci
            || payload.get(9..11) != Some(&[0x07, 0x81])
        {
            return None;
        }
        let cause = *payload.get(11)?;
        push_if(&mut tokens, "sductrl", sductrl, 0);
        push_if(&mut tokens, "bvci", bvci, 2);
        push_if(&mut tokens, "cause", cause, 5);
        pos = 12;
        if payload.get(pos..pos + 2) == Some(&[0x04, 0x82])
            && let Some(nsei) = c_be_u16(payload, pos + 2)
        {
            let _ = write!(tokens, " nsei {nsei}");
            pos += 4;
        }
    } else {
        while pos + 2 < payload.len() {
            let ie = *payload.get(pos)?;
            let len = *payload.get(pos + 1)?;
            if ie == 0x00
                && len == 0x81
                && let Some(&c) = payload.get(pos + 2)
            {
                let _ = write!(tokens, " cause {c}");
                pos += 3;
            } else if ie == 0x04
                && len == 0x82
                && let Some(nsei) = c_be_u16(payload, pos + 2)
            {
                let _ = write!(tokens, " nsei {nsei}");
                pos += 4;
            } else if ie == 0x01
                && len == 0x82
                && let Some(bvci) = c_be_u16(payload, pos + 2)
            {
                let _ = write!(tokens, " bvci {bvci}");
                pos += 4;
            } else {
                break;
            }
        }
    }
    Some(ProtocolDissection {
        protocol: Protocol::Gprsns,
        tokens,
        residual_payload: payload.get(pos..)?.to_vec(),
        explicit_transport: None,
    })
}
