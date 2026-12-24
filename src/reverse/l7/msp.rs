//! Message Send Protocol 2 (MSP) (`msp`) reverse decompiler.
//!
//! Standard: RFC 1312 (<https://datatracker.ietf.org/doc/html/rfc1312>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_str_if};

/// Reads one NUL-terminated UTF-8 string slice starting at `*pos`.
fn next_cstr<'a>(data: &'a [u8], pos: &mut usize) -> Option<&'a str> {
    let rem = data.get(*pos..)?;
    let nul = rem.iter().position(|&b| b == 0)?;
    let s = core::str::from_utf8(rem.get(..nul)?).ok()?;
    *pos = (*pos).checked_add(nul + 1)?;
    Some(s)
}

/// Attempts to dissect a `msp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_msp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.first() != Some(&b'B') {
        return None;
    }
    let mut pos = 1usize;
    let recipient = next_cstr(payload, &mut pos)?;
    let reciptty = next_cstr(payload, &mut pos)?;
    let sender = next_cstr(payload, &mut pos)?;
    let sendtty = next_cstr(payload, &mut pos)?;
    let cookie = next_cstr(payload, &mut pos)?;
    let message = next_cstr(payload, &mut pos)?;
    let residual = payload.get(pos..)?;

    let mut tokens = String::from("msp");
    push_str_if(&mut tokens, "recipient", recipient, "alice");
    push_str_if(&mut tokens, "reciptty", reciptty, "pts/0");
    push_str_if(&mut tokens, "sender", sender, "bob");
    push_str_if(&mut tokens, "sendtty", sendtty, "pts/1");
    push_str_if(&mut tokens, "cookie", cookie, "");
    push_str_if(&mut tokens, "message", message, "Hello!");

    Some(ProtocolDissection {
        protocol: Protocol::Msp,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
