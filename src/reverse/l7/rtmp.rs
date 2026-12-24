//! Real-Time Messaging Protocol (RTMP) (`rtmp`) reverse decompiler.
//!
//! Standard: Adobe RTMP Specification 1.0 (TCP `1935`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};

/// Formats an RTMP message type byte to its canonical keyword or decimal fallback.
fn msgtype_name(val: u8) -> String {
    match val {
        1 => String::from("setchunksize"),
        2 => String::from("abort"),
        3 => String::from("ack"),
        4 => String::from("userctrl"),
        5 => String::from("winacksize"),
        6 => String::from("setpeerbw"),
        8 => String::from("audio"),
        9 => String::from("video"),
        18 => String::from("amf0data"),
        20 => String::from("amf0cmd"),
        other => other.to_string(),
    }
}

/// Attempts to dissect an `rtmp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rtmp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let b0 = *payload.first()?;
    let fmt = (b0 >> 6) & 0x03;
    let csid = b0 & 0x3F;
    if fmt > 3 || csid < 2 {
        return None;
    }
    let ts_b: [u8; 3] = payload.get(1..4)?.try_into().ok()?;
    let ts = u32::from_be_bytes([0, ts_b[0], ts_b[1], ts_b[2]]);
    let len_b: [u8; 3] = payload.get(4..7)?.try_into().ok()?;
    let mlen = usize::try_from(u32::from_be_bytes([0, len_b[0], len_b[1], len_b[2]])).ok()?;
    let msgtype = *payload.get(7)?;
    let streamid = c_le_u32(payload, 8)?;
    let end = 12usize.checked_add(mlen)?;
    let body = payload.get(12..end)?;

    let mut t = String::from("rtmp");
    push_if(&mut t, "fmt", fmt, 0);
    push_if(&mut t, "csid", csid, 2);
    push_if(&mut t, "timestamp", ts, 0);
    let mt = msgtype_name(msgtype);
    push_str_if(&mut t, "msgtype", &mt, "setchunksize");
    push_if(&mut t, "streamid", streamid, 0);

    match msgtype {
        1 if body.len() == 4 => {
            let val = c_be_u32(body, 0)?;
            if (val >> 24) != 0 {
                push_bytes_if(&mut t, "data", body, &[]);
            } else {
                push_if(&mut t, "chunksize", val, 4096);
            }
        }
        2 | 3 if body.len() == 4 => {
            push_if(&mut t, "seqno", c_be_u32(body, 0)?, 0);
        }
        5 if body.len() == 4 => {
            push_if(&mut t, "winacksize", c_be_u32(body, 0)?, 2_500_000);
        }
        6 if body.len() == 5 => {
            push_if(&mut t, "winacksize", c_be_u32(body, 0)?, 2_500_000);
            push_if(&mut t, "limittype", *body.get(4)?, 2);
        }
        _ => {
            push_bytes_if(&mut t, "data", body, &[]);
        }
    }

    Some(sd(
        Protocol::Rtmp,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
