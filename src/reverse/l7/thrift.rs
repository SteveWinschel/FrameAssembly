//! Apache Thrift Binary Protocol (`thrift`) reverse decompiler.
//!
//! Standard: Apache Thrift Binary/Strict Protocol Specification (default TCP 9090).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64, push_flag_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if};

/// Attempts to dissect a `thrift` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_thrift(payload: &[u8]) -> Option<ProtocolDissection> {
    let (framed, start, end) = if payload.len() >= 13
        && let Some(flen) = c_be_u32(payload, 0)
        && let Some(verword) = c_be_u32(payload, 4)
        && (verword & 0xffff_0000) == 0x8001_0000
        && let Some(frame_end) = 4usize.checked_add(usize::try_from(flen).ok()?)
        && frame_end <= payload.len()
    {
        (true, 4usize, frame_end)
    } else {
        (false, 0usize, payload.len())
    };

    let msg = payload.get(start..end)?;
    if msg.len() < 13 {
        return None;
    }
    let tver = c_be_u16(msg, 0)?;
    if tver != 0x8001 {
        return None;
    }
    let tmsgtype = *msg.get(3)?;
    if !(1..=4).contains(&tmsgtype) {
        return None;
    }
    let mlen = usize::try_from(c_be_u32(msg, 4)?).ok()?;
    let m_end = 8usize.checked_add(mlen)?;
    let method = core::str::from_utf8(msg.get(8..m_end)?).ok()?;
    let seqid = c_be_u32(msg, m_end)? as i32;
    let mut pos = m_end.checked_add(4)?;

    let mut tokens = String::from("thrift");
    push_flag_if(&mut tokens, "framed", framed);
    push_hex(&mut tokens, "tversion", u64::from(tver), 0x8001, 4);
    push_if(&mut tokens, "tmsgtype", tmsgtype, 1);
    push_str_if(&mut tokens, "methodname", method, "ping");
    push_if(&mut tokens, "tseqid", seqid, 1);

    let ftype = *msg.get(pos)?;
    pos += 1;
    if ftype != 0 {
        let fid = c_be_u16(msg, pos)?;
        pos = pos.checked_add(2)?;
        push_if(&mut tokens, "fieldtype", ftype, 0);
        push_if(&mut tokens, "fieldid", fid, 1);
        match ftype {
            2 => {
                let v = *msg.get(pos)?;
                pos += 1;
                push_if(&mut tokens, "fieldi32", i32::from(v != 0), 0);
            }
            8 => {
                let v = c_be_u32(msg, pos)? as i32;
                pos = pos.checked_add(4)?;
                push_if(&mut tokens, "fieldi32", v, 0);
            }
            10 => {
                let v = c_be_u64(msg, pos)? as i64;
                pos = pos.checked_add(8)?;
                push_if(&mut tokens, "fieldi32", v as i32, 0);
            }
            11 => {
                let slen = usize::try_from(c_be_u32(msg, pos)?).ok()?;
                pos = pos.checked_add(4)?;
                let s = core::str::from_utf8(msg.get(pos..pos.checked_add(slen)?)?).ok()?;
                pos = pos.checked_add(slen)?;
                push_str_if(&mut tokens, "fieldstr", s, "");
            }
            _ => {}
        }
        if msg.get(pos) == Some(&0) {
            pos += 1;
        }
    }

    let residual = if framed {
        payload.get(end..)?
    } else {
        msg.get(pos..)?
    };

    Some(ProtocolDissection {
        protocol: Protocol::Thrift,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
