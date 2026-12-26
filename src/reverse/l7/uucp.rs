//! UUCP Network Daemon (uucpd) (`uucp`) reverse decompiler.
//!
//! Standard: IANA Port 540 / Taylor UUCP g-protocol spec (<https://www.airs.com/ian/uucp-doc/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::{ProtocolDissection, push_str_if};

/// Returns `true` when `s` contains only valid Taylor UUCP protocol letters.
fn is_uucp_proto_list(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| matches!(b, b'g' | b'i' | b't' | b'e' | b'G' | b'f'))
}

/// Attempts to dissect a `uucp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_uucp(payload: &[u8]) -> Option<ProtocolDissection> {
    let mut tokens = String::from("uucp");
    let end = if let Some(rest) = payload.strip_prefix(b"Shere=") {
        let nul = rest.iter().position(|&b| b == 0)?;
        let system = core::str::from_utf8(rest.get(..nul)?).ok()?;
        push_str_if(&mut tokens, "system", system, "node1");
        let mut pos = 6usize.checked_add(nul + 1)?;
        if let Some(after_shere) = payload.get(pos..)
            && let Some(p_rest) = after_shere.strip_prefix(b"P")
            && let Some(p_nul) = p_rest.iter().position(|&b| b == 0)
            && let Ok(proto) = core::str::from_utf8(p_rest.get(..p_nul)?)
            && is_uucp_proto_list(proto)
        {
            push_str_if(&mut tokens, "protocol", proto, "");
            pos = pos.checked_add(1 + p_nul + 1)?;
        }
        if let Some(after_proto) = payload.get(pos..)
            && !after_proto.is_empty()
            && let Some(c_nul) = after_proto.iter().position(|&b| b == 0)
            && let Ok(cmd) = core::str::from_utf8(after_proto.get(..c_nul)?)
            && !cmd.is_empty()
            && cmd.bytes().all(|b| (0x20..=0x7E).contains(&b))
        {
            push_str_if(&mut tokens, "command", cmd, "");
            pos = pos.checked_add(c_nul + 1)?;
        }
        pos
    } else if let Some(rest) = payload.strip_prefix(b"login:") {
        let lf = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
        let user_bytes = rest
            .get(..lf)?
            .strip_suffix(b"\r")
            .unwrap_or(rest.get(..lf)?);
        let login = core::str::from_utf8(user_bytes).ok()?.trim();
        push_bool_if(&mut tokens, "shere", false, true);
        push_str_if(&mut tokens, "login", login, "");
        let mut pos = if lf < rest.len() {
            6usize.checked_add(lf + 1)?
        } else {
            payload.len()
        };
        if let Some(pw_rest) = payload
            .get(pos..)
            .and_then(|s| s.strip_prefix(b"Password: "))
            && let Some(pw_lf) = pw_rest.iter().position(|&b| b == b'\n')
        {
            let pw_bytes = pw_rest
                .get(..pw_lf)?
                .strip_suffix(b"\r")
                .unwrap_or(pw_rest.get(..pw_lf)?);
            let pw = core::str::from_utf8(pw_bytes).ok()?;
            push_str_if(&mut tokens, "password", pw, "");
            pos = pos.checked_add(10 + pw_lf + 1)?;
        }
        pos
    } else if (payload.starts_with(b"R ")
        || payload.starts_with(b"S ")
        || payload.starts_with(b"E "))
        && let Some(nul) = payload.iter().position(|&b| b == 0)
        && let Ok(cmd) = core::str::from_utf8(payload.get(..nul)?)
        && cmd.bytes().all(|b| (0x20..=0x7E).contains(&b))
    {
        push_bool_if(&mut tokens, "shere", false, true);
        push_str_if(&mut tokens, "command", cmd, "");
        nul.checked_add(1)?
    } else {
        return None;
    };

    Some(ProtocolDissection {
        protocol: Protocol::Uucp,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
