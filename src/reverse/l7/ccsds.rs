//! CCSDS Space Packet Protocol (`ccsds`) reverse decompiler.
//!
//! Standard: CCSDS 133.0-B-2 Space Packet Protocol.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `ccsds` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ccsds(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 7 {
        return None;
    }
    let w0 = c_be_u16(payload, 0)?;
    let w1 = c_be_u16(payload, 2)?;
    let datalen = usize::from(c_be_u16(payload, 4)?);
    let body_len = datalen.checked_add(1)?;
    let end = 6usize.checked_add(body_len)?;
    let body = payload.get(6..end)?;

    let mut t = String::from("ccsds");
    push_if(&mut t, "version", (w0 >> 13) as u8, 0);
    push_if(&mut t, "pkttype", ((w0 >> 12) & 1) as u8, 0);
    push_bool_if(&mut t, "sechdrflag", ((w0 >> 11) & 1) != 0, false);
    push_if(&mut t, "apid", w0 & 0x07FF, 1);
    push_if(&mut t, "seqflags", (w1 >> 14) as u8, 3);
    push_if(&mut t, "seqcount", w1 & 0x3FFF, 0);
    push_bytes_if(
        &mut t,
        "body",
        body,
        crate::builders::l7::ccsds::DEFAULT_USER_DATA,
    );
    Some(sd(
        Protocol::Ccsds,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
