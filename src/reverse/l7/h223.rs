//! ITU-T H.223 Multiplex (`h223`) reverse decompiler.
//!
//! Standard: ITU-T Recommendation H.223 (Annex A/B).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect an `h223` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_h223(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 9 {
        return None;
    }
    let syncflag = c_be_u16(payload, 0)?;
    let trailer = c_be_u16(payload, 7)?;
    if syncflag != trailer {
        return None;
    }
    let mc = *payload.get(2)?;
    if mc > 0x0F {
        return None;
    }
    let mpl = *payload.get(3)?;
    let mut out = String::from("h223");
    push_hex(&mut out, "syncflag", u64::from(syncflag), 0xE14D, 4);
    push_if(&mut out, "mc", mc, 0);
    push_if(&mut out, "mpl", mpl, 1);

    let mid = payload.get(4..7)?;
    let sync_be = syncflag.to_be_bytes();
    if mid != [0x02, sync_be[0], sync_be[1]] {
        let vc = c_be_u16(payload, 4)?;
        let al2seq = *payload.get(6)?;
        push_if(&mut out, "vc", vc, 0);
        push_if(&mut out, "al2seq", al2seq, 0);
    }
    Some(sd(
        Protocol::H223,
        out,
        payload.get(9..).unwrap_or(&[]).to_vec(),
    ))
}
