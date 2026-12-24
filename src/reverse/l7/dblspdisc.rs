//! Dropbox LAN Sync Discovery Protocol (`dblspdisc`) reverse decompiler.
//!
//! Standard: Dropbox LAN Sync Discovery Protocol (UDP 17500 JSON).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Extracts a slice between `start_key` and `end_delim`.
fn between<'a>(s: &'a str, start_key: &str, end_delim: &str) -> Option<&'a str> {
    let i = s.find(start_key)?;
    let r = s.get(i + start_key.len()..)?;
    r.get(..r.find(end_delim)?)
}

/// Attempts to dissect a `dblspdisc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dblspdisc(payload: &[u8]) -> Option<ProtocolDissection> {
    if !payload.starts_with(b"{") {
        return None;
    }
    let json = core::str::from_utf8(payload).ok()?;
    let mut t = String::from("dblspdisc");
    if let (Some(hi), Some(ver), Some(dn), Some(port), Some(ns)) = (
        between(json, "\"host_int\":", ",").and_then(|v| v.parse::<u64>().ok()),
        between(json, "\"version\":[", "]"),
        between(json, "\"displayname\":\"", "\""),
        between(json, "\"port\":", ",").and_then(|v| v.parse::<u16>().ok()),
        between(json, "\"namespaces\":[", "]"),
    ) {
        push_if(&mut t, "hostint", hi, 1);
        push_str_if(&mut t, "version", ver, "1,8");
        push_str_if(&mut t, "displayname", dn, "");
        push_if(&mut t, "syncport", port, 17_500);
        push_str_if(&mut t, "namespaces", ns, "1");
    } else {
        push_str_if(&mut t, "rawjson", json, "");
    }
    Some(sd(Protocol::Dblspdisc, t, alloc::vec::Vec::new()))
}
