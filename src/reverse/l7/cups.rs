//! CUPS Browsing Protocol (`cups`) reverse decompiler.
//!
//! Standard: CUPS Browsing Protocol (IANA UDP 631).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Parses one double-quoted field starting at the opening `"`.
fn take_quoted(input: &str) -> Option<(&str, &str)> {
    let rest = input.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some((rest.get(..end)?, rest.get(end + 1..)?))
}

/// Attempts to dissect a `cups` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cups(payload: &[u8]) -> Option<ProtocolDissection> {
    let lf = payload.iter().position(|&b| b == b'\n')?;
    let line = core::str::from_utf8(payload.get(..lf)?).ok()?;
    let (ptype_s, r1) = line.split_once(' ')?;
    let ptype = u32::from_str_radix(ptype_s, 16).ok()?;
    let (state_s, r2) = r1.split_once(' ')?;
    let state = state_s.parse::<u8>().ok()?;
    if !(3..=5).contains(&state) {
        return None;
    }
    let (uri, r3) = r2.split_once(' ')?;
    if uri.is_empty() {
        return None;
    }
    let (location, r4) = take_quoted(r3)?;
    let (info, r5) = take_quoted(r4.strip_prefix(' ')?)?;
    let (makemodel, tail) = take_quoted(r5.strip_prefix(' ')?)?;

    let mut lease = 0u32;
    let mut jobcount = 0u32;
    let mut accepting = true;
    let mut shared = true;
    for part in tail.split_ascii_whitespace() {
        if let Some(v) = part.strip_prefix("lease-duration=") {
            lease = v.parse::<u32>().ok()?;
        } else if let Some(v) = part.strip_prefix("job-count=") {
            jobcount = v.parse::<u32>().ok()?;
        } else if part == "accepting=false" {
            accepting = false;
        } else if part == "shared=false" {
            shared = false;
        }
    }

    let mut tokens = String::from("cups");
    push_if(&mut tokens, "ptype", ptype, 6);
    push_if(&mut tokens, "state", state, 3);
    push_str_if(&mut tokens, "uri", uri, "ipp://10.0.0.1:631/printers/lp");
    push_str_if(&mut tokens, "location", location, "Lab");
    push_str_if(&mut tokens, "info", info, "Test Printer");
    push_str_if(&mut tokens, "makemodel", makemodel, "Generic PostScript");
    push_if(&mut tokens, "lease", lease, 0);
    push_if(&mut tokens, "jobcount", jobcount, 0);
    push_bool_if(&mut tokens, "accepting", accepting, true);
    push_bool_if(&mut tokens, "shared", shared, true);

    Some(ProtocolDissection {
        protocol: Protocol::Cups,
        tokens,
        residual_payload: payload.get(lf + 1..)?.to_vec(),
        explicit_transport: None,
    })
}
