//! Binary Floor Control Protocol (`bfcp`) reverse decompiler.
//!
//! Standard: RFC 8855 Binary Floor Control Protocol (UDP/TCP 5070).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `bfcp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_bfcp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let ver = payload[0] >> 5;
    let primitive = payload[1];
    if !(1..=2).contains(&ver) || !(1..=18).contains(&primitive) {
        return None;
    }
    let rbit = (payload[0] & 0x10) != 0;
    let fbit = (payload[0] & 0x08) != 0;
    let pdulen = usize::from(c_be_u16(payload, 2)?);
    let end = 12usize.checked_add(pdulen.checked_mul(4)?)?;
    if end > payload.len() {
        return None;
    }
    let confid = c_be_u32(payload, 4)?;
    let txnid = c_be_u16(payload, 8)?;
    let userid = c_be_u16(payload, 10)?;
    let attrs = payload.get(12..end)?;

    let mut t = String::from("bfcp");
    push_if(&mut t, "ver", ver, 1);
    push_bool_if(&mut t, "rbit", rbit, false);
    push_bool_if(&mut t, "fbit", fbit, false);
    push_if(&mut t, "primitive", primitive, 1);
    push_if(&mut t, "confid", confid, 1);
    push_if(&mut t, "txnid", txnid, 1);
    push_if(&mut t, "userid", userid, 1);
    push_bytes_if(&mut t, "attrs", attrs, &[]);
    Some(sd(
        Protocol::Bfcp,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
