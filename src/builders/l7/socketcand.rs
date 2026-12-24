//! Linux-CAN socketcand TCP Daemon (`socketcand`) Layer 7 wire payload builder.
//!
//! Standard: <https://github.com/linux-can/socketcand/blob/master/doc/protocol.md>.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::SocketcandSpec;
use crate::builders::WireContext;

/// Default zero-modifier `socketcand` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x3C, 0x20, 0x6F, 0x70, 0x65, 0x6E, 0x20, 0x63, 0x61, 0x6E, 0x30, 0x20, 0x3E,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `socketcand` wire payload from `spec` and `payload_bytes`.
pub fn build_socketcand_payload(
    _ctx: &WireContext<'_>,
    spec: &SocketcandSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SocketcandSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let cmd = spec.cmd.map(dec).unwrap_or_else(|| String::from("open"));
    let iface = spec.iface.map(dec).unwrap_or_else(|| String::from("can0"));
    let args = spec.args.map(dec).unwrap_or_default();

    let mut frame = String::with_capacity(24 + args.len());
    let _ = write!(frame, "< {cmd}");
    if !iface.is_empty() {
        let _ = write!(frame, " {iface}");
    }
    if !args.is_empty() {
        let _ = write!(frame, " {args}");
    }
    frame.push_str(" >");

    let mut out = Vec::with_capacity(frame.len() + payload_bytes.len());
    out.extend_from_slice(frame.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
