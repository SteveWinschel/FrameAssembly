//! Dictionary Server Protocol (DICT) (`dictp`) Layer 7 wire payload builder.
//!
//! Standard: RFC 2229 (<https://datatracker.ietf.org/doc/html/rfc2229>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::DictpSpec;
use crate::builders::WireContext;

/// Builds a `dictp` wire payload from `spec` and `payload_bytes`.
pub fn build_dictp_payload(
    _ctx: &WireContext<'_>,
    spec: &DictpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut s = String::new();
    let status = spec.status.unwrap_or(0);
    if status != 0 {
        let msg = spec.msg.unwrap_or("ok");
        let _ = write!(s, "{status} {msg}\r\n");
        if let Some(def) = spec.definition
            && !def.is_empty()
        {
            let _ = write!(s, "{def}\r\n.\r\n");
        }
    } else {
        let cmd = spec.command.unwrap_or("DEFINE");
        match cmd {
            "DEFINE" => {
                let _ = write!(
                    s,
                    "DEFINE {} {}\r\n",
                    spec.database.unwrap_or("*"),
                    spec.word.unwrap_or("packet")
                );
            }
            "MATCH" => {
                let _ = write!(
                    s,
                    "MATCH {} {} {}\r\n",
                    spec.database.unwrap_or("*"),
                    spec.strategy.unwrap_or("."),
                    spec.word.unwrap_or("packet")
                );
            }
            "CLIENT" => {
                let _ = write!(s, "CLIENT \"{}\"\r\n", spec.client.unwrap_or("frasm"));
            }
            _ => {
                let _ = write!(s, "{cmd}\r\n");
            }
        }
    }
    let mut out = Vec::with_capacity(s.len() + payload_bytes.len());
    out.extend_from_slice(s.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
