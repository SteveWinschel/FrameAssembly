//! Remote Job Entry (RJE) (`rje`) Layer 7 wire payload builder.
//!
//! Standard: RFC 407 (<https://datatracker.ietf.org/doc/html/rfc407>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::RjeSpec;
use crate::builders::WireContext;

/// Builds a `rje` wire payload from `spec` and `payload_bytes`.
pub fn build_rje_payload(
    _ctx: &WireContext<'_>,
    spec: &RjeSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut line = String::new();
    if let Some(status) = spec.status {
        let text = spec.text.unwrap_or("OK");
        let _ = write!(line, "{status:03} {text}\r\n");
    } else if let Some(text) = spec.text
        && spec.command.is_none()
        && spec.argument.is_none()
    {
        let _ = write!(line, "{text}\r\n");
    } else {
        let cmd = spec.command.unwrap_or("USER");
        let arg = spec
            .argument
            .unwrap_or(if cmd.eq_ignore_ascii_case("USER") {
                "alice"
            } else {
                ""
            });
        if arg.is_empty() {
            let _ = write!(line, "{cmd}\r\n");
        } else {
            let _ = write!(line, "{cmd} {arg}\r\n");
        }
    }
    let mut out = Vec::with_capacity(line.len() + payload_bytes.len());
    out.extend_from_slice(line.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
