//! Landis & Gyr Telegyr 8979 (`lg8979`) reverse decompiler.
//!
//! Standard: Landis & Gyr Telegyr 8979 SCADA RTU Protocol (over TCP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_flag_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect an `lg8979` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lg8979(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 9 || *payload.first()? != 0xFF || *payload.get(8)? != 0 {
        return None;
    }
    let flags = *payload.get(1)?;
    let rtu_byte = *payload.get(2)?;
    let lastblock = (rtu_byte & 0x80) != 0;
    let rtuaddr = rtu_byte & 0x7F;
    let funccode = *payload.get(3)?;
    let startpt = c_be_u16(payload, 4)?;
    let stoppt = c_be_u16(payload, 6)?;

    let mut out = String::from("lg8979");
    push_hex(&mut out, "flags", u64::from(flags), 0, 2);
    push_if(&mut out, "rtuaddr", rtuaddr, 1);
    push_flag_if(&mut out, "lastblock", lastblock);
    push_if(&mut out, "funccode", funccode, 0);
    push_if(&mut out, "startpt", startpt, 0);
    push_if(&mut out, "stoppt", stoppt, 0);
    Some(sd(
        Protocol::Lg8979,
        out,
        payload.get(9..).unwrap_or(&[]).to_vec(),
    ))
}
