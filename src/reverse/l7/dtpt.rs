//! Microsoft DeskTop PassThrough Protocol (`dtpt`) reverse decompiler.
//!
//! Standard: Microsoft ActiveSync DTPT Protocol (TCP 5721).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `dtpt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dtpt(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let version = *payload.first()?;
    let msgtype = *payload.get(1)?;
    if version != 1 || !(1..=20).contains(&msgtype) {
        return None;
    }
    let flags = c_be_u16(payload, 2)?;
    let sessionid = c_be_u32(payload, 4)?;
    let data = payload.get(8..).unwrap_or(&[]);

    let mut t = String::from("dtpt");
    push_if(&mut t, "msgtype", msgtype, 9);
    push_hex(&mut t, "flags", u64::from(flags), 0, 4);
    push_if(&mut t, "sessionid", sessionid, 0);
    push_bytes_if(
        &mut t,
        "data",
        data,
        crate::builders::l7::dtpt::DEFAULT_DATA,
    );
    Some(sd(Protocol::Dtpt, t, Vec::new()))
}
