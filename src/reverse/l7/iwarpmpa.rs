//! iWARP MPA (`iwarpmpa`) reverse decompiler.
//!
//! Standard: RFC 5044 (Marker PDU Aligned Framing for TCP Specification) and RFC 6581.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `iwarpmpa` startup frame payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_iwarpmpa(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20 {
        return None;
    }
    let key = payload.get(0..16)?;
    let isreply = if key == b"MPA ID Req Frame" {
        false
    } else if key == b"MPA ID Rep Frame" {
        true
    } else {
        return None;
    };
    let flags = *payload.get(16)?;
    if (flags & 0x0F) != 0 {
        return None;
    }
    let revision = *payload.get(17)?;
    let pd_len = usize::from(c_be_u16(payload, 18)?);
    let enhanced = (flags & 0x10) != 0;
    let pd_end = 20usize.checked_add(pd_len)?;
    if pd_end > payload.len() {
        return None;
    }

    let mut out = String::from("iwarpmpa");
    push_flag_if(&mut out, "isreply", isreply);
    push_flag_if(&mut out, "marker", (flags & 0x80) != 0);
    push_flag_if(&mut out, "crc", (flags & 0x40) != 0);
    push_flag_if(&mut out, "rejected", (flags & 0x20) != 0);
    push_flag_if(&mut out, "enhanced", enhanced);
    push_if(&mut out, "revision", revision, 1);

    let consumed = if enhanced {
        if pd_len < 4 {
            return None;
        }
        let ird = c_be_u16(payload, 20)? & 0x3FFF;
        let ord = c_be_u16(payload, 22)? & 0x3FFF;
        push_if(&mut out, "ird", ird, 0);
        push_if(&mut out, "ord", ord, 0);
        push_bytes_if(&mut out, "privdata", payload.get(24..pd_end)?, &[]);
        pd_end
    } else if pd_len == 0
        && !isreply
        && flags == 0
        && revision == 1
        && payload.get(20..22) == Some(&[0x00, 0x00])
    {
        22usize
    } else {
        push_bytes_if(&mut out, "privdata", payload.get(20..pd_end)?, &[]);
        pd_end
    };
    Some(sd(
        Protocol::Iwarpmpa,
        out,
        payload.get(consumed..).unwrap_or(&[]).to_vec(),
    ))
}
