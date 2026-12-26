//! giFT Internet File Transfer (`gift`) reverse decompiler.
//!
//! Standard: giFT Interface Protocol (Open Source spec, TCP 1213).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::find_subslice;
use crate::reverse::{ProtocolDissection, push_str_if, sd};

/// Extracts a `key(val)` parameter from `line`.
fn extract_paren<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    let i = line.find(prefix)?;
    let r = line.get(i + prefix.len()..)?;
    r.get(..r.find(')')?)
}

/// Attempts to dissect a `gift` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gift(payload: &[u8]) -> Option<ProtocolDissection> {
    let end_rel = find_subslice(payload, b";\r\n")?;
    let line = core::str::from_utf8(payload.get(..end_rel)?).ok()?;
    let sp = line.find(' ')?;
    let cmd = line.get(..sp)?;
    if cmd.is_empty() || !cmd.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let client = extract_paren(line, "client(")?;
    let version = extract_paren(line, "version(")?;
    let mut t = String::from("gift");
    push_str_if(&mut t, "command", cmd, "ATTACH");
    push_str_if(&mut t, "client", client, "myclient");
    push_str_if(&mut t, "version", version, "1.0");
    let v_needle = alloc::format!("version({version})");
    if let Some(vi) = line.find(&v_needle)
        && let Some(tail) = line.get(vi + v_needle.len()..).map(str::trim)
        && !tail.is_empty()
    {
        push_str_if(&mut t, "arg", tail, "");
    }
    Some(sd(
        Protocol::Gift,
        t,
        payload.get(end_rel + 3..).unwrap_or(&[]).to_vec(),
    ))
}
