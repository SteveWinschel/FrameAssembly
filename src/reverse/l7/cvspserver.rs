//! CVS Password Server Protocol (cvspserver) (`cvspserver`) reverse decompiler.
//!
//! Standard: CVS Client/Server Protocol Spec (TCP 2401).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::push_str_if;
use alloc::string::String;

/// Attempts to dissect a `cvspserver` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cvspserver(payload: &[u8]) -> Option<ProtocolDissection> {
    let text = core::str::from_utf8(payload).ok()?;
    let mut lines = text.split('\n');
    let first = lines.next()?;
    if first.is_empty() {
        return None;
    }
    let mut tokens = String::from("cvspserver");
    push_str_if(&mut tokens, "command", first, "BEGIN AUTH REQUEST");
    let mut consumed = first.len();
    if payload.get(consumed) == Some(&b'\n') {
        consumed += 1;
    }
    let mut auth_idx = 0u8;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if line == "END AUTH REQUEST" || line == "END VERIFICATION REQUEST" {
            consumed +=
                line.len() + usize::from(payload.get(consumed + line.len()) == Some(&b'\n'));
            continue;
        }
        if let Some(v) = line.strip_prefix("Valid-responses ") {
            push_str_if(&mut tokens, "validresp", v, "");
        } else if let Some(v) = line.strip_prefix("Directory ") {
            push_str_if(&mut tokens, "directory", v, "");
        } else if let Some(v) = line.strip_prefix("Entry ") {
            push_str_if(&mut tokens, "entry", v, "");
        } else if let Some(v) = line.strip_prefix("Argument ") {
            push_str_if(&mut tokens, "argument", v, "");
        } else if first.starts_with("BEGIN ") && auth_idx < 3 {
            match auth_idx {
                0 => push_str_if(&mut tokens, "root", line, ""),
                1 => push_str_if(&mut tokens, "username", line, ""),
                _ => push_str_if(&mut tokens, "password", line, ""),
            }
            auth_idx += 1;
        } else {
            break;
        }
        consumed += line.len() + usize::from(payload.get(consumed + line.len()) == Some(&b'\n'));
    }
    Some(ProtocolDissection {
        protocol: Protocol::Cvspserver,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
