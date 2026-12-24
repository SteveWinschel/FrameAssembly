//! BSD Remote Process Execution Protocol (`rexec`) Layer 7 wire payload builder.
//!
//! Standard: BSD rexec Protocol (TCP 512).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::RexecSpec;
use crate::builders::WireContext;

/// Default zero-modifier `rexec` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x30, 0x00, 0x61, 0x6C, 0x69, 0x63, 0x65, 0x00, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x00, 0x69,
    0x64, 0x00,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `rexec` wire payload from `spec` and `payload_bytes`.
pub fn build_rexec_payload(
    _ctx: &WireContext<'_>,
    spec: &RexecSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == RexecSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let port = spec
        .stderrport
        .map(dec)
        .unwrap_or_else(|| String::from("0"));
    let user = spec
        .username
        .map(dec)
        .unwrap_or_else(|| String::from("alice"));
    let pass = spec
        .password
        .map(dec)
        .unwrap_or_else(|| String::from("secret"));
    let cmd = spec.command.map(dec).unwrap_or_else(|| String::from("id"));

    let mut out = Vec::with_capacity(
        port.len() + user.len() + pass.len() + cmd.len() + 4 + payload_bytes.len(),
    );
    out.extend_from_slice(port.as_bytes());
    out.push(0);
    out.extend_from_slice(user.as_bytes());
    out.push(0);
    out.extend_from_slice(pass.as_bytes());
    out.push(0);
    out.extend_from_slice(cmd.as_bytes());
    out.push(0);
    out.extend_from_slice(payload_bytes);
    out
}
