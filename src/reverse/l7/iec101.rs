//! IEC 60870-5-101 (`iec101`) reverse decompiler.
//!
//! Standard: IEC 60870-5-101 Telecontrol Protocol (FT1.2 over TCP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_le_u16;
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect an `iec101` FT1.2 frame payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_iec101(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 15 || *payload.first()? != 0x68 || *payload.get(3)? != 0x68 {
        return None;
    }
    let len1 = *payload.get(1)?;
    let len2 = *payload.get(2)?;
    if len1 != len2 || (len1 != 9 && len1 != 13) {
        return None;
    }
    let body_end = 4usize.checked_add(usize::from(len1))?;
    let total = body_end.checked_add(2)?;
    let body = payload.get(4..body_end)?;
    let csum = *payload.get(body_end)?;
    let stop = *payload.get(body_end + 1)?;
    let expected = body.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    if stop != 0x16 || csum != expected {
        return None;
    }

    let ctrl = *body.first()?;
    let (linkaddr, typeid, vsq, cot, commonaddr, ioa, qoi) = if len1 == 13 {
        let la = c_le_u16(body, 1)?;
        let tid = *body.get(3)?;
        let v = *body.get(4)?;
        let c = c_le_u16(body, 5)?;
        let ca = c_le_u16(body, 7)?;
        let i = u32::from_le_bytes([*body.get(9)?, *body.get(10)?, *body.get(11)?, 0]);
        let q = *body.get(12)?;
        (la, tid, v, c, ca, i, q)
    } else {
        let la = u16::from(*body.get(1)?);
        let tid = *body.get(2)?;
        let v = *body.get(3)?;
        let c = u16::from(*body.get(4)?);
        let ca = u16::from(*body.get(5)?);
        let i = u32::from(c_le_u16(body, 6)?);
        let q = *body.get(8)?;
        (la, tid, v, c, ca, i, q)
    };

    let mut out = String::from("iec101");
    push_hex(&mut out, "ctrl", u64::from(ctrl), 0x49, 2);
    push_if(&mut out, "linkaddr", linkaddr, 1);
    push_if(&mut out, "typeid", typeid, 100);
    push_if(&mut out, "vsq", vsq, 1);
    push_if(&mut out, "cot", cot, 6);
    push_if(&mut out, "commonaddr", commonaddr, 1);
    push_if(&mut out, "ioa", ioa, 0);
    push_if(&mut out, "qoi", qoi, 20);
    Some(sd(
        Protocol::Iec101,
        out,
        payload.get(total..).unwrap_or(&[]).to_vec(),
    ))
}
