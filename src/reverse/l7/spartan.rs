//! Spartan Protocol (`spartan`) reverse decompiler.
//!
//! Standard: Spartan Protocol Specification (<https://spartan.mozz.us/>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `spartan` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_spartan(payload: &[u8]) -> Option<ProtocolDissection> {
    let sep = payload.windows(2).position(|w| w == b"\r\n")?;
    let line = core::str::from_utf8(payload.get(..sep)?).ok()?;
    let body_bytes = payload.get(sep.checked_add(2)?..)?;
    let mut tokens = String::from("spartan");

    if line.len() >= 2
        && line
            .as_bytes()
            .first()
            .is_some_and(|b| (b'0'..=b'5').contains(b))
        && line.as_bytes().get(1) == Some(&b' ')
    {
        let status = *line.as_bytes().first()? - b'0';
        let meta = line.get(2..)?;
        let _ = write!(tokens, " status {status}");
        push_str_if(&mut tokens, "meta", meta, "");
    } else {
        let mut parts = line.split(' ');
        let hosthdr = parts.next()?;
        let path = parts.next()?;
        let len_s = parts.next()?;
        if parts.next().is_some() || !path.starts_with('/') {
            return None;
        }
        let clen: u32 = len_s.parse().ok()?;
        let default_clen = u32::try_from(body_bytes.len()).unwrap_or(u32::MAX);
        push_str_if(&mut tokens, "hosthdr", hosthdr, "example.test");
        push_str_if(&mut tokens, "path", path, "/");
        push_if(&mut tokens, "contentlen", clen, default_clen);
    }

    if !body_bytes.is_empty() {
        let body_str = core::str::from_utf8(body_bytes).ok()?;
        push_str_if(&mut tokens, "body", body_str, "");
    }

    Some(ProtocolDissection {
        protocol: Protocol::Spartan,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
