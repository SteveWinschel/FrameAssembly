//! Quote of the Day (QOTD) (`qotd`) reverse decompiler.
//!
//! Standard: RFC 865 (<https://datatracker.ietf.org/doc/html/rfc865>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::{ProtocolDissection, push_str_if};

/// Attempts to dissect a `qotd` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_qotd(payload: &[u8]) -> Option<ProtocolDissection> {
    let text = core::str::from_utf8(payload).ok()?;
    let (quote, crlf) = if let Some(q) = text.strip_suffix("\r\n") {
        (q, true)
    } else {
        (text, false)
    };
    let mut tokens = String::from("qotd");
    push_str_if(&mut tokens, "quote", quote, "Keep it simple.");
    push_bool_if(&mut tokens, "crlf", crlf, true);

    Some(ProtocolDissection {
        protocol: Protocol::Qotd,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
