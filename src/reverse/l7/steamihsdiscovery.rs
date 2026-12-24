//! Steam In-Home Streaming Discovery Protocol (`steamihsdiscovery`) reverse decompiler.
//!
//! Standard: Valve Steam IHS Discovery UDP Protobuf Protocol (UDP 27036).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Default 8-byte Steam IHS discovery magic signature.
const DEF_SIG: [u8; 8] = [0xff, 0xff, 0xff, 0xff, 0x21, 0x4c, 0x5f, 0xa0];

/// Decodes a bounded protobuf base-128 varint from `data` advancing `pos`.
fn read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = *data.get(*pos)?;
        *pos += 1;
        val |= u64::from(b & 0x7f).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift = shift.checked_add(7)?;
    }
    None
}

/// Attempts to dissect a `steamihsdiscovery` UDP payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_steamihsdiscovery(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 || payload.get(..8) != Some(&DEF_SIG) {
        return None;
    }
    let hlen = usize::try_from(c_le_u32(payload, 8)?).ok()?;
    let h_end = 12usize.checked_add(hlen)?;
    let hdr = payload.get(12..h_end)?;
    let blen = usize::try_from(c_le_u32(payload, h_end)?).ok()?;
    let b_start = h_end.checked_add(4)?;
    let b_end = b_start.checked_add(blen)?;
    let body = payload.get(b_start..b_end)?;

    let mut tokens = String::from("steamihsdiscovery");
    let mut pos = 0usize;
    while pos < hdr.len() {
        let tag = read_varint(hdr, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 0x07;
        if wire != 0 {
            return None;
        }
        let val = read_varint(hdr, &mut pos)?;
        match field {
            1 => push_if(&mut tokens, "msgtype", u32::try_from(val).ok()?, 1),
            2 => push_if(&mut tokens, "clientid", val, 1),
            3 => push_if(&mut tokens, "instanceid", u32::try_from(val).ok()?, 0),
            4 => push_if(&mut tokens, "seqnum", u32::try_from(val).ok()?, 0),
            _ => {}
        }
    }

    if !body.is_empty() {
        let mut bpos = 0usize;
        let mut body_parsed = true;
        let mut host = "";
        let mut os = "";
        let mut cport = 27_031u32;
        let mut steamid = 0u64;
        while bpos < body.len() {
            let Some(tag) = read_varint(body, &mut bpos) else {
                body_parsed = false;
                break;
            };
            let field = tag >> 3;
            let wire = tag & 0x07;
            match (field, wire) {
                (1, 2) | (2, 2) => {
                    let Some(slen_u64) = read_varint(body, &mut bpos) else {
                        body_parsed = false;
                        break;
                    };
                    let Ok(slen) = usize::try_from(slen_u64) else {
                        body_parsed = false;
                        break;
                    };
                    let Some(end) = bpos.checked_add(slen) else {
                        body_parsed = false;
                        break;
                    };
                    let Some(s) = body
                        .get(bpos..end)
                        .and_then(|s| core::str::from_utf8(s).ok())
                    else {
                        body_parsed = false;
                        break;
                    };
                    if field == 1 {
                        host = s;
                    } else {
                        os = s;
                    }
                    bpos = end;
                }
                (3, 0) => {
                    let Some(v) = read_varint(body, &mut bpos).and_then(|x| u32::try_from(x).ok())
                    else {
                        body_parsed = false;
                        break;
                    };
                    cport = v;
                }
                (4, 0) => {
                    let Some(v) = read_varint(body, &mut bpos) else {
                        body_parsed = false;
                        break;
                    };
                    steamid = v;
                }
                _ => {
                    body_parsed = false;
                    break;
                }
            }
        }
        if body_parsed {
            push_str_if(&mut tokens, "hostname", host, "");
            push_str_if(&mut tokens, "osname", os, "");
            push_if(&mut tokens, "connectport", cport, 27_031);
            push_if(&mut tokens, "steamid", steamid, 0);
        } else {
            push_bytes_if(&mut tokens, "bodyhex", body, &[]);
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::Steamihsdiscovery,
        tokens,
        residual_payload: payload.get(b_end..)?.to_vec(),
        explicit_transport: None,
    })
}
