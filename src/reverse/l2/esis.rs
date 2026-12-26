//! ISO 9542 End System to Intermediate System (ES-IS) (`esis`) reverse decompiler.
//!
//! Standard: ISO/IEC 9542 / RFC 995.
//! Accepts both post-LLC stripped slices (`0x82..`) from `reverse::l2::mod` and raw `fe fe 03 82..`.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{push_hex, push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `esis` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_esis(payload: &[u8]) -> Option<ProtocolDissection> {
    let b = payload.strip_prefix(&[0xFE, 0xFE, 0x03]).unwrap_or(payload);
    if b.len() < 10 || b.first() != Some(&0x82) {
        return None;
    }
    let hdrlen = *b.get(1)?;
    let ver = *b.get(2)?;
    let res = *b.get(3)?;
    let pdutype = *b.get(4)?;
    let holdtime = c_be_u16(b, 5)?;
    let checksum = c_be_u16(b, 7)?;
    let mut tokens = String::from("esis");
    push_if(&mut tokens, "version", ver, 1);
    push_if(&mut tokens, "reserved", res, 0);
    push_if(&mut tokens, "pdutype", pdutype, 2);
    push_if(&mut tokens, "holdtime", holdtime, 60);
    push_hex(&mut tokens, "checksum", u64::from(checksum), 0, 4);
    let mut pos = 9usize;
    if pdutype == 6 {
        let nlen = usize::from(*b.get(pos)?);
        pos += 1;
        let nsap = b.get(pos..pos.checked_add(nlen)?)?;
        pos += nlen;
        push_bytes_if(
            &mut tokens,
            "nsap",
            nsap,
            &[0x49, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01],
        );
        if let Some(&slen) = b.get(pos) {
            pos = pos.checked_add(1)?;
            if slen == 6
                && let Some(end) = pos.checked_add(6)
                && let Some(s) = b.get(pos..end)
                && let Ok(mac) = <[u8; 6]>::try_from(s)
            {
                push_mac_if(&mut tokens, "snpa", mac, [0; 6]);
                pos = end;
            }
        }
    } else if pdutype == 4 {
        let nlen = usize::from(*b.get(pos)?);
        pos = pos.checked_add(1)?;
        let nsap = b.get(pos..pos.checked_add(nlen)?)?;
        pos = pos.checked_add(nlen)?;
        push_bytes_if(
            &mut tokens,
            "nsap",
            nsap,
            &[0x49, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01],
        );
    } else {
        let numaddrs = *b.get(pos)?;
        let nlen = usize::from(*b.get(pos.checked_add(1)?)?);
        pos = pos.checked_add(2)?;
        let nsap = b.get(pos..pos.checked_add(nlen)?)?;
        pos = pos.checked_add(nlen)?;
        push_if(&mut tokens, "numaddrs", numaddrs, 1);
        push_bytes_if(
            &mut tokens,
            "nsap",
            nsap,
            &[0x49, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01],
        );
    }
    push_if(&mut tokens, "hdrlen", hdrlen, pos as u8);
    Some(ProtocolDissection {
        protocol: Protocol::Esis,
        tokens,
        residual_payload: b.get(pos..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
