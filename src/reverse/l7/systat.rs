//! Active Users (SYSTAT) (`systat`) reverse decompiler.
//!
//! Standard: RFC 866 (<https://datatracker.ietf.org/doc/html/rfc866>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_str_if};

/// Attempts to dissect a `systat` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_systat(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload == crate::builders::l7::systat::DEFAULT_BODY {
        return Some(ProtocolDissection {
            protocol: Protocol::Systat,
            tokens: String::from("systat"),
            residual_payload: Vec::new(),
            explicit_transport: None,
        });
    }
    let sep = payload.windows(2).position(|w| w == b"\r\n")?;
    let line = core::str::from_utf8(payload.get(..sep)?).ok()?;
    let residual = payload.get(sep.checked_add(2)?..)?.to_vec();
    let mut tokens = String::from("systat");

    let mut cols = line.split_whitespace();
    if let (Some(u), Some(t), Some("10.0.0.1"), None) =
        (cols.next(), cols.next(), cols.next(), cols.next())
    {
        push_str_if(&mut tokens, "user", u, "alice");
        push_str_if(&mut tokens, "tty", t, "pts/0");
    } else if !line.is_empty() && line.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        push_str_if(&mut tokens, "response", line, "");
    } else {
        return None;
    }

    Some(ProtocolDissection {
        protocol: Protocol::Systat,
        tokens,
        residual_payload: residual,
        explicit_transport: None,
    })
}
