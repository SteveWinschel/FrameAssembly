//! Graphite Carbon Plaintext Protocol (`graphite`) reverse decompiler.
//!
//! Standard: Graphite Feeding Your Data Spec (<https://graphite.readthedocs.io/en/latest/feeding-carbon.html>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `graphite` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_graphite(payload: &[u8]) -> Option<ProtocolDissection> {
    let nl = payload.iter().position(|&b| b == b'\n')?;
    let line = core::str::from_utf8(payload.get(..nl)?).ok()?;
    let parts: Vec<&str> = line.split(' ').collect();
    if parts.len() != 3 {
        return None;
    }
    let ts = parts[2].parse::<u64>().ok()?;
    let mut t = String::from("graphite");
    if let Some((metric, tags)) = parts[0].split_once(';') {
        push_str_if(&mut t, "metric", metric, "app.cpu.usage");
        push_str_if(&mut t, "tags", tags, "");
    } else {
        push_str_if(&mut t, "metric", parts[0], "app.cpu.usage");
    }
    push_str_if(&mut t, "value", parts[1], "42.5");
    push_if(&mut t, "timestamp", ts, 1_700_000_000);
    Some(sd(
        Protocol::Graphite,
        t,
        payload.get(nl + 1..).unwrap_or(&[]).to_vec(),
    ))
}
