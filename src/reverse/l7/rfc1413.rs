//! Identification Protocol (IDENT/AUTH) (`rfc1413`) reverse decompiler.
//!
//! Standard: RFC 1413 (<https://datatracker.ietf.org/doc/html/rfc1413>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `rfc1413` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rfc1413(payload: &[u8]) -> Option<ProtocolDissection> {
    if !payload.contains(&b',') {
        return None;
    }
    let lf = payload.iter().position(|&b| b == b'\n')?;
    let line_raw = payload.get(..lf)?;
    let line = core::str::from_utf8(line_raw.strip_suffix(b"\r").unwrap_or(line_raw)).ok()?;
    let residual = payload.get(lf + 1..)?;

    let (ports, rest) = match line.split_once(':') {
        Some((p, r)) => (p.trim(), Some(r.trim())),
        None => (line.trim(), None),
    };
    let (sp_s, cp_s) = ports.split_once(',')?;
    let sp: u16 = sp_s.trim().parse().ok()?;
    let cp: u16 = cp_s.trim().parse().ok()?;

    let mut tokens = String::from("rfc1413");
    push_if(&mut tokens, "serverport", sp, 49152);
    push_if(&mut tokens, "clientport", cp, 22);

    if let Some(resp) = rest {
        push_bool_if(&mut tokens, "response", true, false);
        let (rtype, tail) = resp.split_once(':')?;
        let rtype = rtype.trim();
        let tail = tail.trim();
        push_str_if(&mut tokens, "resptype", rtype, "USERID");
        if rtype.eq_ignore_ascii_case("ERROR") {
            push_str_if(&mut tokens, "errortype", tail, "NO-USER");
        } else if let Some((os, user)) = tail.split_once(':') {
            push_str_if(&mut tokens, "ostype", os.trim(), "UNIX");
            push_str_if(&mut tokens, "userid", user.trim(), "alice");
        } else {
            return None;
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::Rfc1413,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
