//! UUCP Network Daemon (uucpd) (`uucp`) reverse decompiler.
//!
//! Standard: IANA Port 540 / Taylor UUCP g-protocol spec (<https://www.airs.com/ian/uucp-doc/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::{ProtocolDissection, push_str_if};

/// Attempts to dissect a `uucp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_uucp(payload: &[u8]) -> Option<ProtocolDissection> {
    let mut tokens = String::from("uucp");
    let end = if let Some(rest) = payload.strip_prefix(b"Shere=") {
        let nul = rest.iter().position(|&b| b == 0)?;
        let system = core::str::from_utf8(rest.get(..nul)?).ok()?;
        push_str_if(&mut tokens, "system", system, "node1");
        6usize.checked_add(nul + 1)?
    } else {
        let rest = payload.strip_prefix(b"login:")?;
        let lf = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
        let user_bytes = rest
            .get(..lf)?
            .strip_suffix(b"\r")
            .unwrap_or(rest.get(..lf)?);
        let login = core::str::from_utf8(user_bytes).ok()?.trim();
        push_bool_if(&mut tokens, "shere", false, true);
        push_str_if(&mut tokens, "login", login, "");
        if lf < rest.len() {
            6usize.checked_add(lf + 1)?
        } else {
            payload.len()
        }
    };

    Some(ProtocolDissection {
        protocol: Protocol::Uucp,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
