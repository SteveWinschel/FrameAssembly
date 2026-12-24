//! MEF 16 Ethernet Local Management Interface (E-LMI) (`elmi`) reverse decompiler.
//!
//! Standard: MEF 16 Implementation Agreement.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{push_hex, push_if, push_str_if};
use alloc::string::String;

/// Attempts to dissect a `elmi` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_elmi(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 5 {
        return None;
    }
    let ver = *payload.first()?;
    let msgtype = *payload.get(1)?;
    let reporttype = *payload.get(4)?;
    let mut tokens = String::from("elmi");
    push_if(&mut tokens, "version", ver, 1);
    push_hex(&mut tokens, "msgtype", u64::from(msgtype), 0x75, 2);
    push_if(&mut tokens, "reporttype", reporttype, 0);
    let mut pos = 5usize;
    while pos + 2 <= payload.len() {
        let ie = *payload.get(pos)?;
        let ilen = usize::from(*payload.get(pos + 1)?);
        if pos + 2 + ilen > payload.len() {
            break;
        }
        let val = payload.get(pos + 2..pos + 2 + ilen)?;
        match ie {
            0x02 if val.len() == 2 => {
                push_if(&mut tokens, "sendseq", val[0], 1);
                push_if(&mut tokens, "recvseq", val[1], 0);
            }
            0x03 if val.len() == 4 => push_if(&mut tokens, "datainst", c_be_u32(val, 0)?, 0),
            0x11 => {
                if let Ok(s) = core::str::from_utf8(val) {
                    push_str_if(&mut tokens, "uniname", s, "");
                }
            }
            0x21 if val.len() == 3 => {
                push_if(&mut tokens, "evcid", c_be_u16(val, 0)?, 0);
                push_if(&mut tokens, "evcstatus", val[2], 0);
            }
            0x23 => push_bytes_if(&mut tokens, "cevlans", val, &[]),
            _ => break,
        }
        pos += 2 + ilen;
    }
    Some(ProtocolDissection {
        protocol: Protocol::Elmi,
        tokens,
        residual_payload: payload.get(pos..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
