//! Nex Protocol (`nex`) reverse decompiler.
//!
//! Standard: Nightfall Express (Nex) Spec (<https://nightfall.city/nex/info/specification.txt>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_str_if};

/// Attempts to dissect a `nex` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nex(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.starts_with(b"M-SEARCH") || payload.starts_with(b"NOTIFY") || payload.is_empty() {
        return None;
    }
    let text = core::str::from_utf8(payload).ok()?;
    let mut tokens = String::from("nex");
    let residual = if let Some(lf) = text.find('\n')
        && lf + 1 == text.len()
        && text.starts_with('/')
    {
        push_str_if(&mut tokens, "selector", text.get(..lf)?, "/index");
        &[][..]
    } else if let Some(lf) = text.find('\n')
        && text.starts_with('/')
        && !text.get(1..lf)?.contains(' ')
    {
        push_str_if(&mut tokens, "selector", text.get(..lf)?, "/index");
        payload.get(lf + 1..)?
    } else {
        push_str_if(&mut tokens, "body", text, "");
        &[][..]
    };

    Some(ProtocolDissection {
        protocol: Protocol::Nex,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
