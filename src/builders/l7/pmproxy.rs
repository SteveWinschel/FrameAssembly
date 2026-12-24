//! Performance Co-Pilot Proxy (`pmproxy`) wire payload builder.
//!
//! Standard: Performance Co-Pilot `pmproxy` Text Protocol (TCP `44322`).

use crate::ast::PmproxySpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::fmt::Write as _;

/// Builds a `pmproxy` wire payload from `spec` and `payload_bytes`.
pub fn build_pmproxy_payload(
    _ctx: &WireContext<'_>,
    spec: &PmproxySpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let eol = if spec.crlf.unwrap_or(false) {
        "\r\n"
    } else {
        "\n"
    };
    let mut s = alloc::string::String::new();
    if let Some(raw) = spec.raw.filter(|v| !v.is_empty()) {
        s.push_str(raw);
    } else {
        let role = spec.role.unwrap_or("server");
        let ver = spec.version.unwrap_or(1);
        let _ = write!(s, "pmproxy-{role} {ver}");
        if let Some(b) = spec.banner.filter(|v| !v.is_empty()) {
            let _ = write!(s, " {b}");
        }
        if let Some(h) = spec.targethost.filter(|v| !v.is_empty()) {
            let _ = write!(s, " {h} {}", spec.targetport.unwrap_or(44321));
        }
        if spec.secure.unwrap_or(false) {
            s.push_str(" secure");
        }
        if let Some(u) = spec.authuser.filter(|v| !v.is_empty()) {
            let _ = write!(s, " user={u}");
        }
        if let Some(ex) = spec.extras.filter(|v| !v.is_empty()) {
            let _ = write!(s, " {ex}");
        }
        s.push_str(eol);
    }
    let mut out = s.into_bytes();
    out.extend_from_slice(payload_bytes);
    out
}
