//! Discard Protocol (`discard`) reverse decompiler.
//!
//! Standard: RFC 863 Discard Protocol (TCP/UDP 9).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_str_if, sd};

/// Attempts to dissect a `discard` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_discard(payload: &[u8]) -> Option<ProtocolDissection> {
    let mut t = String::from("discard");
    if payload != crate::builders::l7::discard::DEFAULT_BODY {
        if let Ok(s) = core::str::from_utf8(payload)
            && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
        {
            push_str_if(&mut t, "text", s, "discard test payload");
        } else {
            push_bytes_if(&mut t, "data", payload, &[]);
        }
    }
    Some(sd(Protocol::Discard, t, alloc::vec::Vec::new()))
}
