//! Aruba Discovery Protocol (ADP) (`arubaadp`) reverse decompiler.
//!
//! Standard: Aruba ADP (UDP 8200).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{push_hex, push_if, push_ip_if, push_mac_if, push_str_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `arubaadp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_arubaadp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 14 {
        return None;
    }
    let ver = *payload.first()?;
    let opcode = *payload.get(1)?;
    let length = usize::from(c_be_u16(payload, 2)?);
    let flags = c_be_u16(payload, 4)?;
    let seqno = c_be_u16(payload, 6)?;
    let am = payload.get(8..14)?;
    let mut tokens = String::from("arubaadp");
    push_if(&mut tokens, "version", ver, 2);
    push_if(&mut tokens, "opcode", opcode, 1);
    push_hex(&mut tokens, "flags", u64::from(flags), 0, 4);
    push_if(&mut tokens, "seqno", seqno, 0);
    push_mac_if(
        &mut tokens,
        "apmac",
        [am[0], am[1], am[2], am[3], am[4], am[5]],
        [0; 6],
    );
    let end = 14usize.checked_add(length)?.min(payload.len());
    let mut pos = 14usize;
    let domain_only = pos < end
        && payload.get(pos).is_some_and(|&dlen| {
            let d = usize::from(dlen);
            d > 0 && pos + 1 + d == end
        });
    if !domain_only && pos + 4 <= end {
        let sw = Ipv4Addr::new(
            *payload.get(pos)?,
            *payload.get(pos + 1)?,
            *payload.get(pos + 2)?,
            *payload.get(pos + 3)?,
        );
        push_ip_if(&mut tokens, "switchip", sw, Ipv4Addr::UNSPECIFIED);
        pos += 4;
    }
    if pos < end {
        let dlen = usize::from(*payload.get(pos)?);
        if pos + 1 + dlen <= end
            && let Ok(s) = core::str::from_utf8(payload.get(pos + 1..pos + 1 + dlen)?)
        {
            push_str_if(&mut tokens, "domain", s, "");
        }
    }
    Some(ProtocolDissection {
        protocol: Protocol::Arubaadp,
        tokens,
        residual_payload: payload.get(end..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
