//! ATSC 3.0 Low Level Signalling (`lls`) reverse decompiler.
//!
//! Standard: ATSC A/331.

use crate::ast::Protocol;
use crate::reverse::carriers::{gunzip_store_rfc1952, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;

/// Attempts to dissect a `lls` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lls(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 22 {
        return None;
    }
    let tableid = *payload.first()?;
    let groupid = *payload.get(1)?;
    let groupcount = *payload.get(2)?;
    let tablever = *payload.get(3)?;
    let gz = payload.get(4..)?;
    if gz.get(..3) != Some(&[0x1F, 0x8B, 0x08]) {
        return None;
    }
    let def_gz = crate::builders::l7::lls::DEFAULT_BODY.get(4..)?;
    let mut tokens = String::from("lls");
    match tableid {
        1 => {}
        2 => push_flag_if(&mut tokens, "rrt", true),
        3 => push_flag_if(&mut tokens, "systime", true),
        4 => push_flag_if(&mut tokens, "aeat", true),
        5 => push_flag_if(&mut tokens, "onscreen", true),
        other => push_if(&mut tokens, "tableid", other, 1),
    }
    push_if(&mut tokens, "groupid", groupid, 1);
    push_if(&mut tokens, "groupcount", groupcount, 0);
    push_if(&mut tokens, "tablever", tablever, 1);

    let resid_start = if gz.starts_with(def_gz) {
        4 + def_gz.len()
    } else {
        let xml_bytes = gunzip_store_rfc1952(gz)?;
        let xml = core::str::from_utf8(&xml_bytes).ok()?;
        push_str_if(&mut tokens, "xmlbody", xml, "<SLT/>");
        payload.len()
    };
    Some(ProtocolDissection {
        protocol: Protocol::Lls,
        tokens,
        residual_payload: payload.get(resid_start..)?.to_vec(),
        explicit_transport: None,
    })
}
