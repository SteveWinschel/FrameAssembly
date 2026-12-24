//! DNP3 Secure Authentication v5 (IEEE 1815-2012 §7) (`dnp3sa`) reverse decompiler.
//!
//! Standard: IEEE Std 1815-2012 Clause 7 (<https://standards.ieee.org/ieee/1815/5268/>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, c_le_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `dnp3sa` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dnp3sa(payload: &[u8]) -> Option<ProtocolDissection> {
    // Strictly guarded before baseline dnp3 on TCP 20000.
    if payload.len() < 14 || payload[0] != 0x05 || payload[1] != 0x64 || payload[13] != 0x78 {
        return None;
    }
    let link_len = usize::from(payload[2]);
    let app_len = link_len.checked_sub(5)?;
    let dstaddr = c_le_u16(payload, 4)?;
    let srcaddr = c_le_u16(payload, 6)?;
    let expected_hdr_crc = crate::builders::l7::dnp3sa::dnp3_crc16(payload.get(0..8)?);
    if c_le_u16(payload, 8)? != expected_hdr_crc {
        return None;
    }

    let mut pos = 10usize;
    let mut rem = app_len;
    let mut app = Vec::with_capacity(app_len);
    while rem > 0 {
        let take = rem.min(16);
        let chunk = payload.get(pos..pos.checked_add(take)?)?;
        let crc = c_le_u16(payload, pos + take)?;
        if crc != crate::builders::l7::dnp3sa::dnp3_crc16(chunk) {
            return None;
        }
        app.extend_from_slice(chunk);
        pos = pos.checked_add(take + 2)?;
        rem -= take;
    }

    if app.len() < 17 || app[0] != 0xC0 || app[1] != 0xC0 || app[3] != 0x78 || app[5] != 0x5B {
        return None;
    }
    let appfunc = app[2];
    let savar = app[4];
    let obj_len = usize::from(c_le_u16(&app, 7)?);
    if obj_len < 8 || 9 + obj_len > app.len() {
        return None;
    }
    let challengeseq = c_be_u32(&app, 9)?;
    let usrnum = c_le_u16(&app, 13)?;
    let reason = app[15];
    let macalg = app[16];
    let macdata = app.get(17..9 + obj_len)?;

    let mut t = String::from("dnp3sa");
    push_if(&mut t, "srcaddr", srcaddr, 2);
    push_if(&mut t, "dstaddr", dstaddr, 1);
    push_if(&mut t, "appfunc", appfunc, 0x81);
    push_if(&mut t, "savar", savar, 1);
    push_if(&mut t, "challengeseq", challengeseq, 1);
    push_if(&mut t, "usrnum", usrnum, 1);
    push_if(&mut t, "macalg", macalg, 4);
    push_if(&mut t, "reason", reason, 1);
    push_bytes_if(
        &mut t,
        "macdata",
        macdata,
        crate::builders::l7::dnp3sa::DEFAULT_MACDATA,
    );
    Some(sd(
        Protocol::Dnp3sa,
        t,
        payload.get(pos..).unwrap_or(&[]).to_vec(),
    ))
}
