//! HashiCorp Serf / Consul SWIM Gossip (`serf`) reverse decompiler.
//!
//! Standard: HashiCorp Serf / Memberlist Wire Spec (<https://github.com/hashicorp/memberlist/blob/master/net.go>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Reads a MessagePack string starting at `pos`.
fn read_mp_str<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a str> {
    let tag = *buf.get(*pos)?;
    *pos = pos.checked_add(1)?;
    let len = if (0xA0..=0xBF).contains(&tag) {
        usize::from(tag & 0x1F)
    } else if tag == 0xD9 {
        let l = usize::from(*buf.get(*pos)?);
        *pos = pos.checked_add(1)?;
        l
    } else {
        return None;
    };
    let end = pos.checked_add(len)?;
    let s = core::str::from_utf8(buf.get(*pos..end)?).ok()?;
    *pos = end;
    Some(s)
}

/// Reads a MessagePack unsigned integer (up to `u32`) starting at `pos`.
fn read_mp_u32(buf: &[u8], pos: &mut usize) -> Option<u32> {
    let tag = *buf.get(*pos)?;
    *pos = pos.checked_add(1)?;
    match tag {
        0x00..=0x7F => Some(u32::from(tag)),
        0xCC => {
            let v = u32::from(*buf.get(*pos)?);
            *pos = pos.checked_add(1)?;
            Some(v)
        }
        0xCD => {
            let v = u32::from(c_be_u16(buf, *pos)?);
            *pos = pos.checked_add(2)?;
            Some(v)
        }
        0xCE => {
            let v = c_be_u32(buf, *pos)?;
            *pos = pos.checked_add(4)?;
            Some(v)
        }
        _ => None,
    }
}

/// Attempts to dissect a `serf` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_serf(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload == crate::builders::l7::serf::DEFAULT_BODY {
        return Some(ProtocolDissection {
            protocol: Protocol::Serf,
            tokens: String::from("serf"),
            residual_payload: Vec::new(),
            explicit_transport: None,
        });
    }
    if payload.len() < 2 {
        return None;
    }
    let msgtype = *payload.first()?;
    if msgtype > 12 {
        return None;
    }
    let body = payload.get(1..)?;
    let mut tokens = String::from("serf");
    push_if(&mut tokens, "msgtype", msgtype, 0);

    let first = *body.first()?;
    if (0x80..=0x8F).contains(&first) {
        let count = usize::from(first & 0x0F);
        let mut pos = 1usize;
        let mut seqno: Option<u32> = None;
        let mut node: Option<&str> = None;
        let mut incarnation: Option<u32> = None;
        let mut portnum: Option<u16> = None;
        let mut ok = true;
        for _ in 0..count {
            let Some(k) = read_mp_str(body, &mut pos) else {
                ok = false;
                break;
            };
            match k {
                "seq" => {
                    let Some(v) = read_mp_u32(body, &mut pos) else {
                        ok = false;
                        break;
                    };
                    seqno = Some(v);
                }
                "node" => {
                    let Some(v) = read_mp_str(body, &mut pos) else {
                        ok = false;
                        break;
                    };
                    node = Some(v);
                }
                "incarnation" => {
                    let Some(v) = read_mp_u32(body, &mut pos) else {
                        ok = false;
                        break;
                    };
                    incarnation = Some(v);
                }
                "port" => {
                    let Some(v) = read_mp_u32(body, &mut pos).and_then(|x| u16::try_from(x).ok())
                    else {
                        ok = false;
                        break;
                    };
                    portnum = Some(v);
                }
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok && pos == body.len() {
            if let Some(s) = seqno {
                push_if(&mut tokens, "seqno", s, 1);
            }
            if let Some(n) = node {
                push_str_if(&mut tokens, "node", n, "node1");
            }
            if let Some(inc) = incarnation {
                let _ = write!(tokens, " incarnation {inc}");
            }
            if let Some(p) = portnum {
                let _ = write!(tokens, " portnum {p}");
            }
            return Some(ProtocolDissection {
                protocol: Protocol::Serf,
                tokens,
                residual_payload: Vec::new(),
                explicit_transport: None,
            });
        }
    }

    push_bytes_if(&mut tokens, "raw", body, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Serf,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
