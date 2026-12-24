//! OpenTSDB Telnet Put Protocol (`opentsdb`) reverse decompiler.
//!
//! Standard: OpenTSDB Telnet API Spec (<http://opentsdb.net/docs/build/html/api_telnet/index.html>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Default Unix timestamp (`1_700_000_000`).
const DEFAULT_TIMESTAMP: u64 = 1_700_000_000;

/// Attempts to dissect a `opentsdb` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_opentsdb(payload: &[u8]) -> Option<ProtocolDissection> {
    let lf = payload.iter().position(|&b| b == b'\n')?;
    let line = core::str::from_utf8(payload.get(..lf)?).ok()?;
    let residual = payload.get(lf + 1..)?;

    let mut tokens = String::from("opentsdb");
    if let Some(rest) = line.strip_prefix("put ") {
        let mut parts = rest.splitn(4, ' ');
        let metric = parts.next()?;
        let ts: u64 = parts.next()?.parse().ok()?;
        let value = parts.next()?;
        let tags = parts.next().unwrap_or("");
        push_str_if(&mut tokens, "metric", metric, "sys.cpu.user");
        push_if(&mut tokens, "timestamp", ts, DEFAULT_TIMESTAMP);
        push_str_if(&mut tokens, "value", value, "42.5");
        push_str_if(&mut tokens, "tags", tags, "host=web01");
    } else if matches!(line, "stats" | "version" | "diediedie" | "dropcaches") {
        push_str_if(&mut tokens, "command", line, "put");
    } else {
        return None;
    }

    Some(ProtocolDissection {
        protocol: Protocol::Opentsdb,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
