//! SGs Application Part (`sgsap`) reverse decompiler.
//!
//! Standard: 3GPP TS 29.118.

use crate::ast::Protocol;
use crate::reverse::carriers::push_flag_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;

/// Decodes 3GPP TBCD octets into an ASCII digit string.
fn decode_tbcd(raw: &[u8]) -> Option<String> {
    let mut out = String::with_capacity(raw.len() * 2);
    for &b in raw {
        let lo = b & 0x0F;
        if lo > 9 {
            return None;
        }
        out.push(char::from(b'0' + lo));
        let hi = b >> 4;
        if hi == 0x0F {
            break;
        }
        if hi > 9 {
            return None;
        }
        out.push(char::from(b'0' + hi));
    }
    Some(out)
}

/// Decodes DNS-label FQDN bytes into a dotted ASCII string.
fn decode_dns_name(raw: &[u8]) -> Option<String> {
    let mut out = String::new();
    let mut pos = 0usize;
    while let Some(&len) = raw.get(pos) {
        pos += 1;
        if len == 0 {
            return (pos == raw.len()).then_some(out);
        }
        let end = pos.checked_add(usize::from(len))?;
        let label = core::str::from_utf8(raw.get(pos..end)?).ok()?;
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(label);
        pos = end;
    }
    None
}

/// Attempts to dissect a `sgsap` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sgsap(payload: &[u8]) -> Option<ProtocolDissection> {
    let msgtype = *payload.first()?;
    let mut tokens = String::from("sgsap");
    match msgtype {
        0x1D => {}
        0x01 => push_flag_if(&mut tokens, "pagingreq", true),
        0x02 => push_flag_if(&mut tokens, "pagingrej", true),
        0x06 => push_flag_if(&mut tokens, "servreq", true),
        0x07 => push_flag_if(&mut tokens, "dlunitdata", true),
        0x08 => push_flag_if(&mut tokens, "ulunitdata", true),
        0x09 => push_flag_if(&mut tokens, "luareq", true),
        0x15 => push_flag_if(&mut tokens, "resetind", true),
        0x16 => push_flag_if(&mut tokens, "resetack", true),
        other => push_if(&mut tokens, "msgtype", other, 0x1D),
    }
    let mut pos = 1usize;
    while pos + 2 <= payload.len() {
        let ie = *payload.get(pos)?;
        let len = usize::from(*payload.get(pos + 1)?);
        let Some(val) = payload.get(pos + 2..pos + 2 + len) else {
            break;
        };
        match ie {
            0x08 if len == 1 => push_if(&mut tokens, "cause", *val.first()?, 1),
            0x01 => {
                let Some(imsi) = decode_tbcd(val) else {
                    break;
                };
                push_str_if(&mut tokens, "imsi", &imsi, "");
            }
            0x09 => {
                let Some(name) = decode_dns_name(val) else {
                    break;
                };
                push_str_if(&mut tokens, "mmename", &name, "");
            }
            0x0A => {
                let Some(name) = decode_dns_name(val) else {
                    break;
                };
                push_str_if(&mut tokens, "vlrname", &name, "");
            }
            _ => break,
        }
        pos += 2 + len;
    }
    Some(ProtocolDissection {
        protocol: Protocol::Sgsap,
        tokens,
        residual_payload: payload.get(pos..)?.to_vec(),
        explicit_transport: None,
    })
}
