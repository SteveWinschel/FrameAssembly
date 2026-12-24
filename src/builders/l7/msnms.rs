//! MSN Messenger Service (MSNP) (`msnms`) wire payload builder.
//!
//! Standard: MSNP (TCP `1863`).

use crate::ast::MsnmsSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::fmt::Write as _;

/// Builds an `msnms` wire payload from `spec` and `payload_bytes`.
pub fn build_msnms_payload(
    _ctx: &WireContext<'_>,
    spec: &MsnmsSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + payload_bytes.len());
    if let Some(raw) = spec.raw.filter(|s| !s.is_empty()) {
        out.extend_from_slice(raw.as_bytes());
        if !raw.ends_with("\r\n") {
            out.extend_from_slice(b"\r\n");
        }
    } else {
        let cmd = spec.cmd.unwrap_or("VER");
        let trid = spec.trid.unwrap_or(1);
        let mut line = alloc::string::String::new();
        let _ = write!(line, "{cmd} {trid}");
        if let Some(args) = spec.args.filter(|s| !s.is_empty()) {
            let _ = write!(line, " {args}");
        } else if cmd == "CVR" {
            let _ = write!(
                line,
                " {} {} {}",
                spec.locale.unwrap_or("0x0409"),
                spec.os.unwrap_or("linux"),
                spec.email.unwrap_or(""),
            );
        } else if cmd == "USR" {
            let _ = write!(
                line,
                " {} I {}",
                spec.authmode.unwrap_or("SSO"),
                spec.email.unwrap_or(""),
            );
        } else if let Some(d) = spec.dialect.filter(|s| !s.is_empty()) {
            let _ = write!(line, " {d} CVR0");
        } else {
            line.push_str(" MSNP18 CVR0");
        }
        line.push_str("\r\n");
        out.extend_from_slice(line.as_bytes());
        if let Some(body) = spec.body.filter(|s| !s.is_empty()) {
            out.extend_from_slice(body.as_bytes());
        }
    }
    out.extend_from_slice(payload_bytes);
    out
}
