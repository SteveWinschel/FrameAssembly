//! BSD Remote Shell Protocol (`rsh`) reverse decompiler.
//!
//! Standard: BSD `rsh` / `rcmd` Protocol (TCP 514).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_flag_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect an `rsh` TCP payload, deferring to `syslog` on non-rsh framing.
pub(crate) fn dissect_rsh(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload == b"0\0" {
        return Some(ProtocolDissection {
            protocol: Protocol::Rsh,
            tokens: String::from("rsh keepalive"),
            residual_payload: alloc::vec::Vec::new(),
            explicit_transport: None,
        });
    }

    if let Some(&b0) = payload.first()
        && b0 <= 1
    {
        let err = core::str::from_utf8(payload.get(1..)?).ok()?;
        let mut tokens = String::from("rsh errbyte");
        push_str_if(&mut tokens, "errtext", err, "");
        return Some(ProtocolDissection {
            protocol: Protocol::Rsh,
            tokens,
            residual_payload: alloc::vec::Vec::new(),
            explicit_transport: None,
        });
    }

    // Must start with ASCII digits (never '<' syslog PRI).
    if !payload.first().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let nul_count = payload.iter().filter(|&&b| b == 0).count();
    if nul_count < 3 {
        return None;
    }

    let n0 = payload.iter().position(|&b| b == 0)?;
    let port_str = core::str::from_utf8(payload.get(..n0)?).ok()?;
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let stderrport: u16 = port_str.parse().ok()?;

    let r1 = payload.get(n0 + 1..)?;
    let n1 = r1.iter().position(|&b| b == 0)?;
    let cuser = core::str::from_utf8(r1.get(..n1)?).ok()?;

    let r2 = r1.get(n1 + 1..)?;
    let n2 = r2.iter().position(|&b| b == 0)?;
    let suser = core::str::from_utf8(r2.get(..n2)?).ok()?;

    let r3 = r2.get(n2 + 1..)?;
    let (cmd_bytes, trailing, noclientnul) = if let Some(n3) = r3.iter().position(|&b| b == 0) {
        (r3.get(..n3)?, r3.get(n3 + 1..)?, false)
    } else {
        (r3, &[][..], true)
    };
    let cmd = core::str::from_utf8(cmd_bytes).ok()?;
    if !cmd.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return None;
    }

    let mut tokens = String::from("rsh");
    push_if(&mut tokens, "stderrport", stderrport, 0);
    push_str_if(&mut tokens, "clientuser", cuser, "alice");
    push_str_if(&mut tokens, "serveruser", suser, "bob");
    push_str_if(&mut tokens, "command", cmd, "id");
    push_flag_if(&mut tokens, "noclientnul", noclientnul);

    let residual = if !trailing.is_empty()
        && let Ok(sd) = core::str::from_utf8(trailing)
    {
        push_str_if(&mut tokens, "streamdata", sd, "");
        &[][..]
    } else {
        trailing
    };

    Some(ProtocolDissection {
        protocol: Protocol::Rsh,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
