//! RSYNC File Synchroniser Protocol (`rsync`) reverse decompiler.
//!
//! Standard: rsync daemon protocol (IANA TCP 873).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect an `rsync` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rsync(payload: &[u8]) -> Option<ProtocolDissection> {
    let lf = payload.iter().position(|&b| b == b'\n')?;
    let crlf = lf > 0 && payload.get(lf - 1) == Some(&b'\r');
    let line_end = if crlf { lf - 1 } else { lf };
    let line = core::str::from_utf8(payload.get(..line_end)?).ok()?;

    let mut tokens = String::from("rsync");
    if line == "@RSYNCD: OK" {
        push_str_if(&mut tokens, "kind", "ok", "greeting");
    } else if line == "@RSYNCD: EXIT" {
        push_str_if(&mut tokens, "kind", "exit", "greeting");
    } else if let Some(chal) = line.strip_prefix("@RSYNCD: AUTHREQD ") {
        push_str_if(&mut tokens, "kind", "authreq", "greeting");
        push_str_if(&mut tokens, "challenge", chal, "");
    } else if let Some(ver_part) = line.strip_prefix("@RSYNCD: ") {
        let mut parts = ver_part.splitn(2, ' ');
        let ver = parts.next()?;
        let digest = parts.next().unwrap_or("");
        let mut nums = ver.splitn(2, '.');
        let major = nums.next()?.parse::<u32>().ok()?;
        let minor = nums.next().unwrap_or("0").parse::<u32>().ok()?;
        push_if(&mut tokens, "major", major, 31);
        push_if(&mut tokens, "minor", minor, 0);
        push_str_if(&mut tokens, "digest", digest, "");
    } else if let Some(err) = line.strip_prefix("@ERROR: ") {
        push_str_if(&mut tokens, "kind", "error", "greeting");
        push_str_if(&mut tokens, "errtext", err, "");
    } else if let Some(motd) = line.strip_prefix("MOTD: ") {
        push_str_if(&mut tokens, "kind", "motd", "greeting");
        push_str_if(&mut tokens, "motd", motd, "");
    } else if let Some((module, rest)) = line.split_once('\t') {
        push_str_if(&mut tokens, "kind", "module", "greeting");
        push_str_if(&mut tokens, "module", module, "");
        push_str_if(&mut tokens, "motd", rest, "");
    } else {
        return None;
    }
    push_bool_if(&mut tokens, "crlf", crlf, false);

    Some(ProtocolDissection {
        protocol: Protocol::Rsync,
        tokens,
        residual_payload: payload.get(lf + 1..)?.to_vec(),
        explicit_transport: None,
    })
}
