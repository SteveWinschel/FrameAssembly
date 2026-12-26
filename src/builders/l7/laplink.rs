//! Laplink (`laplink`) Layer 7 wire payload builder.
//!
//! Standard: Laplink Gold/PCsync Wire Protocol (IANA TCP/UDP 1547).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::LaplinkSpec;
use crate::builders::WireContext;

/// Default Laplink identification header (`0xFF08C200`).
pub(crate) const DEFAULT_IDENT: u32 = 0xFF08_C200;

/// Builds a `laplink` wire payload from `spec` and `payload_bytes`.
pub fn build_laplink_payload(
    _ctx: &WireContext<'_>,
    spec: &LaplinkSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let ident = spec.ident.unwrap_or(DEFAULT_IDENT);
    let hostname = spec
        .hostname
        .map(|raw| crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)));
    let host_bytes = hostname.as_deref().map_or(&[][..], str::as_bytes);
    let host_len = u16::try_from(host_bytes.len()).unwrap_or(u16::MAX);

    let mut out = Vec::with_capacity(6 + usize::from(host_len) + payload_bytes.len());
    out.extend_from_slice(&ident.to_be_bytes());
    out.extend_from_slice(&host_len.to_be_bytes());
    out.extend_from_slice(&host_bytes[..usize::from(host_len)]);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
