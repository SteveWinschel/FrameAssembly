//! Open Charge Point Protocol (OCPP 1.6J/2.0.1) (`ocpp`) reverse decompiler.
//!
//! Standard: Open Charge Alliance OCPP 1.6J / 2.0.1 (<https://openchargealliance.org/protocols/open-charge-point-protocol/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::ocpp::DEFAULT_JSON_BODY;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Parses a leading double-quoted JSON string token (without escapes) from `input`.
fn take_quoted(input: &str) -> Option<(&str, &str)> {
    let rest = input.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some((rest.get(..end)?, rest.get(end.checked_add(1)?..)?))
}

/// Attempts to dissect a `ocpp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ocpp(payload: &[u8]) -> Option<ProtocolDissection> {
    let text = core::str::from_utf8(payload).ok()?;
    let inner = text.strip_prefix('[')?;
    let end_idx = inner.rfind(']')?;
    let array_body = inner.get(..end_idx)?;
    let residual = inner.get(end_idx.checked_add(1)?..)?.as_bytes();
    let (msgtype, after_mt) = if let Some(r) = array_body.strip_prefix("2,") {
        (2u8, r)
    } else if let Some(r) = array_body.strip_prefix("3,") {
        (3u8, r)
    } else {
        let r = array_body.strip_prefix("4,")?;
        (4u8, r)
    };
    let (uniq, r1) = take_quoted(after_mt)?;
    let r1 = r1.strip_prefix(',')?;
    let mut t = String::from("ocpp");
    push_if(&mut t, "msgtype", msgtype, 2);
    push_str_if(&mut t, "msguniqid", uniq, "19223201");
    let jsonbody = match msgtype {
        2 => {
            let (action, r2) = take_quoted(r1)?;
            push_str_if(&mut t, "action", action, "BootNotification");
            r2.strip_prefix(',')?
        }
        4 => {
            let (errcode, r2) = take_quoted(r1)?;
            let r2 = r2.strip_prefix(',')?;
            let (errdesc, r3) = take_quoted(r2)?;
            push_str_if(&mut t, "errcode", errcode, "InternalError");
            push_str_if(&mut t, "errdesc", errdesc, "");
            r3.strip_prefix(',')?
        }
        _ => r1,
    };
    if !jsonbody.starts_with('{') || !jsonbody.ends_with('}') {
        return None;
    }
    push_str_if(&mut t, "jsonbody", jsonbody, DEFAULT_JSON_BODY);
    Some(sd(Protocol::Ocpp, t, residual.to_vec()))
}
