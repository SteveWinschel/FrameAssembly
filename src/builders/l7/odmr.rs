//! On-Demand Mail Relay (ODMR) (`odmr`) Layer 7 wire payload builder.
//!
//! Standard: RFC 2645 (<https://datatracker.ietf.org/doc/html/rfc2645>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::OdmrSpec;
use crate::builders::WireContext;

/// Builds a `odmr` wire payload from `spec` and `payload_bytes`.
pub fn build_odmr_payload(
    _ctx: &WireContext<'_>,
    spec: &OdmrSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut line = String::new();
    if let Some(status) = spec.status {
        let msg = spec.message.unwrap_or("OK");
        let _ = write!(line, "{status:03} {msg}\r\n");
    } else {
        let cmd = spec.command.unwrap_or("ATRN");
        if cmd.eq_ignore_ascii_case("QUIT") {
            line.push_str("QUIT\r\n");
        } else if cmd.eq_ignore_ascii_case("AUTH") {
            let mech = spec.mechanism.unwrap_or("CRAM-MD5");
            if let Some(ad) = spec.authdata {
                let _ = write!(line, "AUTH {mech} {ad}\r\n");
            } else {
                let _ = write!(line, "AUTH {mech}\r\n");
            }
        } else {
            let domain = spec.domain.unwrap_or("example.test");
            let _ = write!(line, "{cmd} {domain}\r\n");
        }
    }
    let mut out = Vec::with_capacity(line.len() + payload_bytes.len());
    out.extend_from_slice(line.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
