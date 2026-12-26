//! IBM WebSphere MQ (`mq`) reverse decompiler.
//!
//! Standard: IBM MQ Transmission Segment Header (TSH, TCP 1414).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::mq::DEFAULT_LUWID;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_le_u16, c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `mq` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mq(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 28 {
        return None;
    }
    let sid = payload.get(..4)?;
    let structid = match sid {
        b"TSH " => "TSH ",
        b"TSHC" => "TSHC",
        b"TSHM" => "TSHM",
        _ => return None,
    };
    let byteorder = *payload.get(8)?;
    if byteorder != 1 && byteorder != 2 {
        return None;
    }
    let le = byteorder == 2;
    let seg_len = if le {
        c_le_u32(payload, 4)?
    } else {
        c_be_u32(payload, 4)?
    };
    let seg_usize = usize::try_from(seg_len).ok()?;
    if (seg_len != 28 && seg_len != 36) || payload.len() < seg_usize {
        return None;
    }
    if payload.get(26..28)? != [0x00, 0x00] {
        return None;
    }
    let segtype = *payload.get(9)?;
    let cflags1 = *payload.get(10)?;
    let cflags2 = *payload.get(11)?;
    let luwid = payload.get(12..20)?;
    let encoding = if le {
        c_le_u32(payload, 20)?
    } else {
        c_be_u32(payload, 20)?
    };
    let ccsid_raw = if le {
        c_le_u16(payload, 24)?
    } else {
        c_be_u16(payload, 24)?
    };
    let ccsid = i16::from_ne_bytes(ccsid_raw.to_ne_bytes());
    let mut t = String::from("mq");
    push_str_if(&mut t, "structid", structid, "TSH ");
    push_if(&mut t, "byteorder", byteorder, 1);
    push_if(&mut t, "segtype", segtype, 1);
    push_if(&mut t, "cflags1", cflags1, 1);
    push_if(&mut t, "cflags2", cflags2, 0);
    push_bytes_if(&mut t, "luwid", luwid, &DEFAULT_LUWID);
    push_if(&mut t, "encoding", encoding, 0);
    push_if(&mut t, "ccsid", ccsid, 0);
    if seg_len == 36 {
        let convid = if le {
            c_le_u32(payload, 28)?
        } else {
            c_be_u32(payload, 28)?
        };
        let reqid = if le {
            c_le_u32(payload, 32)?
        } else {
            c_be_u32(payload, 32)?
        };
        push_if(&mut t, "convid", convid, 0);
        push_if(&mut t, "reqid", reqid, 0);
    }
    Some(sd(Protocol::Mq, t, payload.get(seg_usize..)?.to_vec()))
}
