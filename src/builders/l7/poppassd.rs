//! Eudora POP Password Change Protocol (`poppassd`) Layer 7 wire payload builder.
//!
//! Standard: poppassd de facto RFC spec (<https://www.ietf.org/archive/id/draft-gellens-password-00.txt>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::PoppassdSpec;
use crate::builders::WireContext;

/// Builds a `poppassd` wire payload from `spec` and `payload_bytes`.
pub fn build_poppassd_payload(
    _ctx: &WireContext<'_>,
    spec: &PoppassdSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut line = String::new();
    if let Some(status) = spec.status {
        let msg = spec.message.unwrap_or("OK");
        let _ = write!(line, "{status:03} {msg}\r\n");
    } else {
        let cmd = spec.command.unwrap_or("user");
        if cmd.eq_ignore_ascii_case("quit") {
            line.push_str("quit\r\n");
        } else {
            let val = spec.value.unwrap_or(if cmd.eq_ignore_ascii_case("user") {
                "alice"
            } else {
                ""
            });
            let _ = write!(line, "{cmd} {val}\r\n");
        }
    }
    let mut out = Vec::with_capacity(line.len() + payload_bytes.len());
    out.extend_from_slice(line.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
