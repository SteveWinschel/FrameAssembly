//! Echo Protocol (`echoproto`) reverse decompiler.
//!
//! Standard: RFC 862 Echo Protocol (TCP/UDP 7).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_str_if, sd};

/// Attempts to dissect an `echoproto` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_echoproto(payload: &[u8]) -> Option<ProtocolDissection> {
    let mut t = String::from("echoproto");
    if payload != crate::builders::l7::echoproto::DEFAULT_BODY {
        if let Ok(s) = core::str::from_utf8(payload)
            && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
        {
            push_str_if(&mut t, "text", s, "hello echo");
        } else {
            push_bytes_if(&mut t, "data", payload, &[]);
        }
    }
    Some(sd(Protocol::Echoproto, t, alloc::vec::Vec::new()))
}
