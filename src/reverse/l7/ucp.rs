//! EMI/UCP SMSC Protocol (`ucp`) reverse decompiler.
//!
//! Standard: CMG/Logica EMI/UCP v4.x.

use crate::ast::Protocol;
use crate::reverse::carriers::push_flag_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

/// Attempts to dissect a `ucp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ucp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 18 || payload.first() != Some(&0x02) {
        return None;
    }
    let etx = payload.iter().position(|&b| b == 0x03)?;
    let frame = core::str::from_utf8(payload.get(1..etx)?).ok()?;
    if frame.len() < 16 {
        return None;
    }
    let bytes = frame.as_bytes();
    if bytes.get(2) != Some(&b'/')
        || bytes.get(8) != Some(&b'/')
        || bytes.get(10) != Some(&b'/')
        || bytes.get(13) != Some(&b'/')
    {
        return None;
    }
    let trn: u8 = frame.get(0..2)?.parse().ok()?;
    let decl_len: usize = frame.get(3..8)?.parse().ok()?;
    if decl_len != frame.len() {
        return None;
    }
    let optype = frame.get(9..10)?;
    let ot: u8 = frame.get(11..13)?.parse().ok()?;
    let last_slash = frame.rfind('/')?;
    if last_slash < 14 {
        return None;
    }
    let data = frame.get(14..last_slash)?;

    let mut tokens = String::from("ucp");
    push_if(&mut tokens, "trn", trn, 1);
    push_if(&mut tokens, "ot", ot, 31);
    if optype == "R" {
        let mut parts = data.split('/');
        match parts.next()? {
            "A" => {
                push_flag_if(&mut tokens, "resack", true);
                if let Some(msg) = parts.next() {
                    push_str_if(&mut tokens, "msg", msg, "");
                }
            }
            "N" => {
                push_flag_if(&mut tokens, "nack", true);
                if let Some(es) = parts.next()
                    && let Ok(ec) = es.parse::<u8>()
                {
                    let _ = write!(tokens, " errcode {ec}");
                }
                if let Some(msg) = parts.next() {
                    push_str_if(&mut tokens, "msg", msg, "");
                }
            }
            _ => return None,
        }
    } else if optype == "O" {
        let parts: Vec<&str> = data.split('/').collect();
        if ot == 60
            && let (Some(&adc), Some(&user), Some(&pass)) =
                (parts.first(), parts.get(4), parts.get(6))
        {
            push_str_if(&mut tokens, "adc", adc, "1234");
            push_str_if(&mut tokens, "username", user, "");
            push_str_if(&mut tokens, "password", pass, "");
        } else if let (Some(&adc), Some(&oadc), Some(&msg)) =
            (parts.first(), parts.get(1), parts.get(5))
        {
            push_str_if(&mut tokens, "adc", adc, "1234");
            push_str_if(&mut tokens, "oadc", oadc, "");
            push_str_if(&mut tokens, "msg", msg, "");
        } else if parts.len() == 2
            && let (Some(&adc), Some(&pid)) = (parts.first(), parts.get(1))
        {
            push_str_if(&mut tokens, "adc", adc, "1234");
            push_str_if(&mut tokens, "pid", pid, "0539");
        } else {
            return None;
        }
    } else {
        return None;
    }

    Some(ProtocolDissection {
        protocol: Protocol::Ucp,
        tokens,
        residual_payload: payload.get(etx + 1..)?.to_vec(),
        explicit_transport: None,
    })
}
