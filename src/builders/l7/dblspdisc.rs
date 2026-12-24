//! Dropbox LAN Sync Discovery Protocol (`dblspdisc`) Layer 7 wire payload builder.
//!
//! Standard: Dropbox LAN Sync Discovery Protocol (UDP 17500 JSON).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::DblspdiscSpec;
use crate::builders::WireContext;

/// Builds a `dblspdisc` wire payload from `spec` and `payload_bytes`.
pub fn build_dblspdisc_payload(
    _ctx: &WireContext<'_>,
    spec: &DblspdiscSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let json = if let Some(raw) = spec.rawjson
        && !raw.is_empty()
    {
        crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
    } else {
        let mut s = String::new();
        let _ = write!(
            s,
            "{{\"host_int\":{},\"version\":[{}],\"displayname\":\"{}\",\"port\":{},\"namespaces\":[{}]}}",
            spec.hostint.unwrap_or(1),
            spec.version.unwrap_or("1,8"),
            spec.displayname.unwrap_or(""),
            spec.syncport.unwrap_or(17_500),
            spec.namespaces.unwrap_or("1"),
        );
        s
    };
    let mut out = Vec::with_capacity(json.len() + payload_bytes.len());
    out.extend_from_slice(json.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
