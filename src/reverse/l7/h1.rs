//! Siemens SINEC H1 Protocol (`h1`) reverse decompiler.
//!
//! Standard: Siemens SINEC H1 (Fetch/Write over ISO-on-TCP RFC 1006).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `h1` (TPKT + COTP DT + `S5`) payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_h1(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 14 {
        return None;
    }
    if payload.get(0..2) != Some(&[0x03, 0x00])
        || payload.get(4..6) != Some(&[0x02, 0xf0])
        || payload.get(7..9) != Some(b"S5")
    {
        return None;
    }
    let tpkt_len = usize::from(c_be_u16(payload, 2)?);
    if tpkt_len < 14 || tpkt_len > payload.len() {
        return None;
    }
    let cotp_nr = *payload.get(6)?;
    let eot = (cotp_nr & 0x80) != 0;
    let tpduref = cotp_nr & 0x7f;
    let h1len = *payload.get(9)?;
    if payload.get(10..12) != Some(&[0x01, 0x03]) {
        return None;
    }
    let opcode = *payload.get(12)?;
    let reqblocktype = *payload.get(13)?;

    let mut tokens = String::from("h1");
    let data_start = if reqblocktype == 0x0f && tpkt_len >= 18 {
        if payload.get(14) != Some(&0x03) {
            return None;
        }
        let resvalue = *payload.get(15)?;
        push_if(&mut tokens, "h1len", h1len, 11);
        push_if(&mut tokens, "opcode", opcode, 3);
        push_if(&mut tokens, "resvalue", resvalue, 0);
        push_if(&mut tokens, "tpduref", tpduref, 0);
        push_bool_if(&mut tokens, "eot", eot, true);
        push_hex(&mut tokens, "reqblocktype", u64::from(reqblocktype), 3, 2);
        if payload.get(16..18) == Some(&[0xff, 0x02]) {
            18usize
        } else {
            16usize
        }
    } else if tpkt_len >= 23 && payload.get(14) == Some(&0x08) {
        let org = *payload.get(15)?;
        let dbnr = *payload.get(16)?;
        let dwnr = c_be_u16(payload, 17)?;
        let dlen = i16::from_be_bytes(payload.get(19..21)?.try_into().ok()?);
        push_if(&mut tokens, "h1len", h1len, 16);
        push_if(&mut tokens, "opcode", opcode, 3);
        push_if(&mut tokens, "org", org, 1);
        push_if(&mut tokens, "dbnr", dbnr, 1);
        push_if(&mut tokens, "dwnr", dwnr, 0);
        push_if(&mut tokens, "dlen", dlen, 2);
        push_if(&mut tokens, "tpduref", tpduref, 0);
        push_bool_if(&mut tokens, "eot", eot, true);
        push_hex(&mut tokens, "reqblocktype", u64::from(reqblocktype), 3, 2);
        if payload.get(21..23) == Some(&[0xff, 0x02]) {
            23usize
        } else {
            21usize
        }
    } else {
        return None;
    };

    let h1data = payload.get(data_start..tpkt_len)?;
    push_bytes_if(&mut tokens, "h1data", h1data, &[]);

    let residual = payload.get(tpkt_len..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::H1, tokens, residual))
}
