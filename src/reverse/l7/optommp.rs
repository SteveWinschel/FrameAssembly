//! Opto 22 OptoMMP Memory Map Protocol (`optommp`) reverse decompiler.
//!
//! Standard: Opto 22 OptoMMP Protocol Guide (Doc 1465, UDP/TCP 2001).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::optommp::DEFAULT_DST_OFFSET;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `optommp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_optommp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 || (*payload.get(2)? & 0x03) != 0 || payload.get(14..16)? != [0x00, 0x00]
    {
        return None;
    }
    let destid = c_be_u16(payload, 0)?;
    let tl = (*payload.get(2)? >> 2) & 0x3F;
    let b3 = *payload.get(3)?;
    let tcode = (b3 >> 4) & 0x0F;
    let rcode = b3 & 0x0F;
    let srcid = c_be_u16(payload, 4)?;
    let off_slice = payload.get(6..12)?;
    let dstoffset = u64::from_be_bytes([
        0,
        0,
        *off_slice.first()?,
        *off_slice.get(1)?,
        *off_slice.get(2)?,
        *off_slice.get(3)?,
        *off_slice.get(4)?,
        *off_slice.get(5)?,
    ]);
    let datalen = c_be_u16(payload, 12)?;
    let data_end = 16usize.checked_add(usize::from(datalen))?;
    let data = payload.get(16..data_end)?;
    let mut t = String::from("optommp");
    push_if(&mut t, "destid", destid, 0);
    push_if(&mut t, "tl", tl, 0);
    push_if(&mut t, "tcode", tcode, 5);
    push_if(&mut t, "rcode", rcode, 0);
    push_if(&mut t, "srcid", srcid, 0);
    push_hex(&mut t, "dstoffset", dstoffset, DEFAULT_DST_OFFSET, 12);
    push_bytes_if(&mut t, "data", data, &[]);
    Some(sd(Protocol::Optommp, t, payload.get(data_end..)?.to_vec()))
}
