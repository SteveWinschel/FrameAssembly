//! BSD Remote Process Execution Protocol (`rexec`) reverse decompiler.
//!
//! Standard: BSD rexec Protocol (TCP 512).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_str_if};

/// Attempts to dissect a `rexec` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rexec(payload: &[u8]) -> Option<ProtocolDissection> {
    let n0 = payload.iter().position(|&b| b == 0)?;
    let port = core::str::from_utf8(payload.get(..n0)?).ok()?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let r1 = payload.get(n0 + 1..)?;
    let n1 = r1.iter().position(|&b| b == 0)?;
    let user = core::str::from_utf8(r1.get(..n1)?).ok()?;
    let r2 = r1.get(n1 + 1..)?;
    let n2 = r2.iter().position(|&b| b == 0)?;
    let pass = core::str::from_utf8(r2.get(..n2)?).ok()?;
    let r3 = r2.get(n2 + 1..)?;
    let n3 = r3.iter().position(|&b| b == 0)?;
    let cmd = core::str::from_utf8(r3.get(..n3)?).ok()?;
    let residual = r3.get(n3 + 1..)?;

    let mut tokens = String::from("rexec");
    push_str_if(&mut tokens, "stderrport", port, "0");
    push_str_if(&mut tokens, "username", user, "alice");
    push_str_if(&mut tokens, "password", pass, "secret");
    push_str_if(&mut tokens, "command", cmd, "id");

    Some(ProtocolDissection {
        protocol: Protocol::Rexec,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
