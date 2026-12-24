//! BSD Comsat / Biff Notification (`comsat`) Layer 7 wire payload builder.
//!
//! Standard: BSD 4.2 comsat(8) (<https://man.openbsd.org/comsat.8>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::ComsatSpec;
use crate::builders::WireContext;

/// Builds a `comsat` wire payload from `spec` and `payload_bytes`.
pub fn build_comsat_payload(
    _ctx: &WireContext<'_>,
    spec: &ComsatSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut line = String::new();
    if let Some(raw) = spec.raw
        && !raw.is_empty()
    {
        let decoded = crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw));
        line.push_str(&decoded);
    } else {
        let user = spec.user.unwrap_or("alice");
        let offset = spec.offset.unwrap_or(0);
        let mailbox = spec.mailbox.unwrap_or("/var/mail/alice");
        if mailbox.is_empty() {
            let _ = writeln!(line, "{user}@{offset}");
        } else {
            let _ = writeln!(line, "{user}@{offset}:{mailbox}");
        }
    }
    let mut out = Vec::with_capacity(line.len() + payload_bytes.len());
    out.extend_from_slice(line.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
