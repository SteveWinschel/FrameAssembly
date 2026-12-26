//! SeedLink Seismology Waveform Streaming (`seedlink`) reverse decompiler.
//!
//! Standard: GEOFON SeedLink v3.1 Spec (<https://www.seiscomp.de/doc/apps/seedlink.html>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_str_if};

/// Returns `true` when `cmd` is a known SeedLink v3.1 command keyword.
fn is_seedlink_cmd(cmd: &str) -> bool {
    matches!(
        cmd.to_ascii_uppercase().as_str(),
        "HELLO" | "STATION" | "SELECT" | "DATA" | "FETCH" | "TIME" | "END" | "CAT" | "INFO" | "BYE"
    )
}

/// Attempts to dissect a `seedlink` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_seedlink(payload: &[u8]) -> Option<ProtocolDissection> {
    let lf = payload.iter().position(|&b| b == b'\n')?;
    let line_bytes = payload
        .get(..lf)?
        .strip_suffix(b"\r")
        .unwrap_or(payload.get(..lf)?);
    let line = core::str::from_utf8(line_bytes).ok()?;
    let end = lf.checked_add(1)?;

    let mut tokens = String::from("seedlink");
    let mut parts = line.split_whitespace();
    let first = parts.next().unwrap_or("");
    if !first.is_empty() && is_seedlink_cmd(first) {
        push_str_if(&mut tokens, "command", first, "HELLO");
        if first.eq_ignore_ascii_case("STATION") {
            let sta = parts.next().unwrap_or("");
            let net = parts.next().unwrap_or("");
            push_str_if(&mut tokens, "station", sta, "");
            push_str_if(&mut tokens, "network", net, "");
        } else if first.eq_ignore_ascii_case("SELECT") {
            let sel = parts.next().unwrap_or("");
            push_str_if(&mut tokens, "selector", sel, "");
        } else if first.eq_ignore_ascii_case("DATA") || first.eq_ignore_ascii_case("FETCH") {
            let seq = parts.next().unwrap_or("");
            push_str_if(&mut tokens, "seqnum", seq, "");
        }
    } else if !line.is_empty() && line.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        push_str_if(&mut tokens, "response", line, "");
    } else {
        return None;
    }

    Some(ProtocolDissection {
        protocol: Protocol::Seedlink,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
