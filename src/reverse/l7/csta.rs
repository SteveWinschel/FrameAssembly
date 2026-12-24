//! ECMA-269/323/354 CSTA XML over TCP (`csta`) reverse decompiler.
//!
//! Standard: ECMA-354 / ECMA-323 (<https://www.ecma-international.org/publications-and-standards/standards/ecma-354/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Default CSTA XML body matching `DEFAULT_BODY`.
const DEFAULT_XML: &str = r#"<StartApplicationSession xmlns="ecma-354"/>"#;

/// Attempts to dissect a `csta` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_csta(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 || payload[0] != 0x00 {
        return None;
    }
    let ver = c_be_u16(payload, 0)?;
    let total = usize::from(c_be_u16(payload, 2)?);
    if total < 8 || total > payload.len() {
        return None;
    }
    let invokeid = core::str::from_utf8(payload.get(4..8)?).ok()?;
    let xml = core::str::from_utf8(payload.get(8..total)?).ok()?;

    let mut t = String::from("csta");
    push_if(&mut t, "cstaversion", ver, 0);
    push_str_if(&mut t, "invokeid", invokeid, "0001");
    push_str_if(&mut t, "xmlbody", xml, DEFAULT_XML);
    Some(sd(
        Protocol::Csta,
        t,
        payload.get(total..).unwrap_or(&[]).to_vec(),
    ))
}
