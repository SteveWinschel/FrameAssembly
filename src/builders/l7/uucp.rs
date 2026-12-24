//! UUCP Network Daemon (uucpd) (`uucp`) Layer 7 wire payload builder.
//!
//! Standard: IANA Port 540 / Taylor UUCP g-protocol spec (<https://www.airs.com/ian/uucp-doc/>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::UucpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `uucp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x53, 0x68, 0x65, 0x72, 0x65, 0x3D, 0x6E, 0x6F, 0x64, 0x65, 0x31, 0x00,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `uucp` wire payload from `spec` and `payload_bytes`.
pub fn build_uucp_payload(
    _ctx: &WireContext<'_>,
    spec: &UucpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == UucpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let system = spec
        .system
        .map(dec)
        .unwrap_or_else(|| String::from("node1"));
    let login = spec.login.map(dec).unwrap_or_default();
    let mut out = Vec::with_capacity(32 + payload_bytes.len());
    if spec.shere.unwrap_or(true) {
        let mut s = String::with_capacity(8 + system.len());
        let _ = write!(s, "Shere={system}");
        out.extend_from_slice(s.as_bytes());
        out.push(0);
    } else if !login.is_empty() {
        let mut s = String::with_capacity(16 + login.len());
        let _ = write!(s, "login: {login}\r\n");
        out.extend_from_slice(s.as_bytes());
    } else {
        out.extend_from_slice(b"login:\r\n");
    }
    out.extend_from_slice(payload_bytes);
    out
}
