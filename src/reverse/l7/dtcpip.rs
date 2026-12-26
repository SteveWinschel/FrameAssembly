//! DTCP-IP Content Protection Protocol (`dtcpip`) reverse decompiler.
//!
//! Standard: DTLA DTCP-IP Specification (TCP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `dtcpip` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dtcpip(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    let typeid = *payload.first()?;
    let length = usize::from(c_be_u16(payload, 1)?);
    if length < 3 {
        return None;
    }
    let end = 3usize.checked_add(length)?;
    let b3 = *payload.get(3)?;
    let ctype = (b3 >> 4) & 0x0F;
    let category = b3 & 0x0F;
    let akeid = *payload.get(4)?;
    let subfunc = *payload.get(5)?;
    let body = payload.get(6..end)?;

    let mut t = String::from("dtcpip");
    push_if(&mut t, "typeid", typeid, 1);
    push_if(&mut t, "ctype", ctype, 0);
    push_if(&mut t, "category", category, 0);
    push_if(&mut t, "akeid", akeid, 0);
    push_if(&mut t, "subfunc", subfunc, 0);
    push_bytes_if(
        &mut t,
        "body",
        body,
        crate::builders::l7::dtcpip::DEFAULT_AKE_BODY,
    );
    Some(sd(
        Protocol::Dtcpip,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
