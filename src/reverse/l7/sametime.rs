//! IBM/Lotus Sametime Community Protocol (`sametime`) reverse decompiler.
//!
//! Standard: IBM/Lotus Sametime Community TCP Protocol (TCP 1533).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if};

/// Attempts to dissect a `sametime` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sametime(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20 {
        return None;
    }
    let stlen = c_be_u32(payload, 0)?;
    let sttype = c_be_u16(payload, 4)?;
    if !matches!(sttype, 0x0000 | 0x0001 | 0x0002 | 0x0004..=0x0007 | 0x8009) {
        return None;
    }
    let stoptions = c_be_u16(payload, 6)?;
    let channelid = c_be_u32(payload, 8)?;
    let frame_end = 4usize.checked_add(usize::try_from(stlen).ok()?)?;

    let (ext, residual, len_override) = if frame_end >= 20 && frame_end <= payload.len() {
        (
            payload.get(20..frame_end)?,
            payload.get(frame_end..)?,
            false,
        )
    } else {
        (payload.get(20..)?, &[][..], true)
    };

    let mut tokens = String::from("sametime");
    push_hex(&mut tokens, "sttype", u64::from(sttype), 1, 4);
    push_hex(&mut tokens, "stoptions", u64::from(stoptions), 0, 4);
    push_if(&mut tokens, "channelid", channelid, 0);

    if ext.len() >= 20 {
        let majorver = c_be_u16(ext, 0)?;
        let minorver = c_be_u16(ext, 2)?;
        let srvapp = c_be_u32(ext, 4)?;
        let serviceid = c_be_u32(ext, 8)?;
        let logintype = c_be_u16(ext, 12)?;
        let ulen = usize::from(c_be_u16(ext, 14)?);
        let u_end = 16usize.checked_add(ulen)?;
        let uid = core::str::from_utf8(ext.get(16..u_end)?).ok()?;
        let plen = usize::from(c_be_u16(ext, u_end)?);
        let p_start = u_end.checked_add(2)?;
        let p_end = p_start.checked_add(plen)?;
        let pw = core::str::from_utf8(ext.get(p_start..p_end)?).ok()?;
        let blen = usize::from(c_be_u16(ext, p_end)?);
        let b_start = p_end.checked_add(2)?;
        let b_end = b_start.checked_add(blen)?;
        let body = ext.get(b_start..b_end)?;
        push_if(&mut tokens, "majorver", majorver, 30);
        push_if(&mut tokens, "minorver", minorver, 29);
        push_if(&mut tokens, "srvapp", srvapp, 0);
        push_if(&mut tokens, "serviceid", serviceid, 0);
        push_if(&mut tokens, "logintype", logintype, 0);
        push_str_if(&mut tokens, "userid", uid, "");
        push_str_if(&mut tokens, "password", pw, "");
        push_bytes_if(&mut tokens, "bodyhex", body, &[]);
    }
    if len_override {
        push_if(&mut tokens, "stlen", stlen, (16 + ext.len()) as u32);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Sametime,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
