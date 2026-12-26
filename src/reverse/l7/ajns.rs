//! AllJoyn Name Service Protocol (`ajns`) reverse decompiler.
//!
//! Standard: AllJoyn Name Service v0/v1 (UDP/TCP 9956).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect an `ajns` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ajns(payload: &[u8]) -> Option<ProtocolDissection> {
    let ver = *payload.first()?;
    let questions = *payload.get(1)?;
    let answers = *payload.get(2)?;
    let timer = u16::from(*payload.get(3)?);
    let sendver = ver >> 4;
    let msgver = ver & 0x0F;

    let mut t = String::from("ajns");
    push_if(&mut t, "sendver", sendver, 0);
    push_if(&mut t, "msgver", msgver, 0);
    push_if(&mut t, "questions", questions, 0);

    let mut end = 4usize;
    let mut parsed_isat = false;
    if answers > 0
        && let (Some(&flags), Some(&count), Some(nsport)) =
            (payload.get(4), payload.get(5), c_be_u16(payload, 6))
        && (flags & 0x80) != 0
        && count <= 1
    {
        let mut pos = 8usize;
        let mut guid_slice: Option<&[u8]> = None;
        if (flags & 0x40) != 0 {
            let g = payload.get(pos..pos.checked_add(16)?)?;
            guid_slice = Some(g);
            pos = pos.checked_add(16)?;
        }
        let mut busname: Option<&str> = None;
        if count == 1 {
            let nlen = usize::from(*payload.get(pos)?);
            pos = pos.checked_add(1)?;
            let nb = payload.get(pos..pos.checked_add(nlen)?)?;
            busname = core::str::from_utf8(nb).ok();
            if busname.is_some() {
                pos = pos.checked_add(nlen)?;
            }
        }
        if count == 0 || busname.is_some() {
            parsed_isat = true;
            end = pos;
            push_if(&mut t, "answers", answers, 1);
            push_if(&mut t, "timer", timer, 0);
            if let Some(name) = busname {
                push_str_if(&mut t, "busname", name, "");
            }
            if let Some(g) = guid_slice {
                push_bytes_if(&mut t, "guid", g, &[]);
            }
            push_if(&mut t, "nsport", nsport, 0);
        }
    }

    if !parsed_isat {
        push_if(&mut t, "answers", answers, 0);
        push_if(&mut t, "timer", timer, 0);
    }

    Some(sd(
        Protocol::Ajns,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
