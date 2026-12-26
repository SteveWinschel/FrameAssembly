//! AUTOSAR Bus Mirroring Protocol (`busmirroring`) reverse decompiler.
//!
//! Standard: AUTOSAR R20-11 Specification of Bus Mirroring (UDP 30511).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `busmirroring` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_busmirroring(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 14 {
        return None;
    }
    let version = *payload.first()?;
    let seqno = *payload.get(1)?;
    let [b0, b1, b2, b3, b4, b5]: [u8; 6] = payload.get(2..8)?.try_into().ok()?;
    let sec = u64::from_be_bytes([0, 0, b0, b1, b2, b3, b4, b5]);
    let nsec = c_be_u32(payload, 8)?;
    let datalen = usize::from(c_be_u16(payload, 12)?);
    let end = 14usize.checked_add(datalen)?;
    if end > payload.len() {
        return None;
    }

    let mut t = String::from("busmirroring");
    push_if(&mut t, "version", version, 1);
    push_if(&mut t, "seqno", seqno, 1);
    push_if(&mut t, "sec", sec, 0);
    push_if(&mut t, "nsec", nsec, 0);

    if datalen >= 7 {
        let item = payload.get(14..end)?;
        let nettype = *item.first()?;
        let netid = *item.get(1)?;
        let canid = c_be_u32(item, 2)?;
        let dlc = *item.get(6)?;
        let data = item.get(7..)?;
        let def_dlc = u8::try_from(data.len().min(64)).unwrap_or(64);
        push_if(&mut t, "nettype", nettype, 0);
        push_if(&mut t, "netid", netid, 0);
        push_hex(&mut t, "canid", u64::from(canid), 0, 3);
        push_if(&mut t, "dlc", dlc, def_dlc);
        push_bytes_if(&mut t, "data", data, &[]);
    } else if datalen != 0 {
        return None;
    }

    Some(sd(
        Protocol::Busmirroring,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
