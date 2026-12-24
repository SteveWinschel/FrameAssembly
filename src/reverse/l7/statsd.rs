//! StatsD Metrics Protocol (`statsd`) reverse decompiler.
//!
//! Standard: Etsy StatsD Metric Specification (<https://github.com/statsd/statsd/blob/master/docs/metric_types.md>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_str_if};

/// Attempts to dissect a `statsd` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_statsd(payload: &[u8]) -> Option<ProtocolDissection> {
    if !payload.contains(&b':') || !payload.contains(&b'|') {
        return None;
    }
    let text = core::str::from_utf8(payload).ok()?;
    let trimmed = text.strip_suffix('\n');

    let mut tokens = String::from("statsd");
    if let Some(line) = trimmed
        && !line.contains('\n')
        && let Some((metric, rest)) = line.split_once(':')
        && let Some((value, tail)) = rest.split_once('|')
    {
        let mut parts = tail.split('|');
        let mtype = parts.next()?;
        let mut samplerate = "";
        let mut tags = "";
        let mut ok = true;
        for part in parts {
            if let Some(sr) = part.strip_prefix('@') {
                samplerate = sr;
            } else if let Some(tg) = part.strip_prefix('#') {
                tags = tg;
            } else {
                ok = false;
                break;
            }
        }
        if ok {
            push_str_if(&mut tokens, "metric", metric, "http.requests");
            push_str_if(&mut tokens, "value", value, "1");
            push_str_if(&mut tokens, "mtype", mtype, "c");
            push_str_if(&mut tokens, "samplerate", samplerate, "");
            push_str_if(&mut tokens, "tags", tags, "");
        } else {
            push_str_if(&mut tokens, "raw", text, "");
        }
    } else {
        push_str_if(&mut tokens, "raw", text, "");
    }

    Some(ProtocolDissection {
        protocol: Protocol::Statsd,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
