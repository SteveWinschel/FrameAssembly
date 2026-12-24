//! CORBA GIOP (`giop`) reverse decompiler.
//!
//! Standard: OMG CORBA 3.x General Inter-ORB Protocol (IIOP TCP 2809).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, c_le_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Reads a `u32` at `off` respecting `le`.
fn read_u32(b: &[u8], off: usize, le: bool) -> Option<u32> {
    if le {
        c_le_u32(b, off)
    } else {
        c_be_u32(b, off)
    }
}

/// Attempts to dissect a `giop` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_giop(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 || payload.get(0..4) != Some(b"GIOP") {
        return None;
    }
    let majorver = payload[4];
    let minorver = payload[5];
    let flags = payload[6];
    let le = (flags & 0x01) != 0;
    let frag = (flags & 0x02) != 0;
    let ziop = (flags & 0x04) != 0;
    let msgtype = payload[7];
    let msgsize = usize::try_from(read_u32(payload, 8, le)?).ok()?;
    let end = 12usize.checked_add(msgsize)?;
    let body = payload.get(12..end)?;

    let mut t = String::from("giop");
    push_if(&mut t, "majorver", majorver, 1);
    push_if(&mut t, "minorver", minorver, 2);
    push_bool_if(&mut t, "littleendian", le, false);
    push_bool_if(&mut t, "fragment", frag, false);
    push_bool_if(&mut t, "ziop", ziop, false);
    push_if(&mut t, "msgtype", msgtype, 5);

    match msgtype {
        0 if body.len() >= 16 => {
            let reqid = read_u32(body, 0, le)?;
            let klen = usize::try_from(read_u32(body, 12, le)?).ok()?;
            let kend = 16usize.checked_add(klen)?;
            let objkey = body.get(16..kend)?;
            let op_off = (kend + 3) & !3;
            push_if(&mut t, "reqid", reqid, 1);
            push_bytes_if(&mut t, "objkey", objkey, &[]);
            if let Some(olen) = read_u32(body, op_off, le).and_then(|v| usize::try_from(v).ok())
                && let Some(op_raw) = body.get(op_off + 4..op_off.checked_add(4 + olen)?)
                && let Ok(op_str) =
                    core::str::from_utf8(op_raw.strip_suffix(&[0]).unwrap_or(op_raw))
            {
                push_str_if(&mut t, "operation", op_str, "");
            }
        }
        1 if body.len() >= 12 => {
            let reqid = read_u32(body, 0, le)?;
            let status = read_u32(body, 4, le)?;
            push_if(&mut t, "reqid", reqid, 1);
            push_if(&mut t, "replystatus", status, 0);
        }
        3 if body.len() >= 12 => {
            let reqid = read_u32(body, 0, le)?;
            let klen = usize::try_from(read_u32(body, 8, le)?).ok()?;
            let objkey = body.get(12..12usize.checked_add(klen)?)?;
            push_if(&mut t, "reqid", reqid, 1);
            push_bytes_if(&mut t, "objkey", objkey, &[]);
        }
        _ => {}
    }

    Some(sd(
        Protocol::Giop,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
