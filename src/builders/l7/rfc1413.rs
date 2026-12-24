//! Identification Protocol (IDENT/AUTH) (`rfc1413`) Layer 7 wire payload builder.
//!
//! Standard: RFC 1413 (<https://datatracker.ietf.org/doc/html/rfc1413>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Rfc1413Spec;
use crate::builders::WireContext;

/// Default zero-modifier `rfc1413` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x34, 0x39, 0x31, 0x35, 0x32, 0x2C, 0x20, 0x32, 0x32, 0x0D, 0x0A,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `rfc1413` wire payload from `spec` and `payload_bytes`.
pub fn build_rfc1413_payload(
    _ctx: &WireContext<'_>,
    spec: &Rfc1413Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == Rfc1413Spec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let sp = spec.serverport.unwrap_or(49152);
    let cp = spec.clientport.unwrap_or(22);
    let mut line = String::with_capacity(48);
    if spec.response.unwrap_or(false) {
        let rt = spec
            .resptype
            .map(dec)
            .unwrap_or_else(|| String::from("USERID"));
        if rt.eq_ignore_ascii_case("ERROR") {
            let err = spec
                .errortype
                .map(dec)
                .unwrap_or_else(|| String::from("NO-USER"));
            let _ = write!(line, "{sp}, {cp} : ERROR : {err}\r\n");
        } else {
            let os = spec.ostype.map(dec).unwrap_or_else(|| String::from("UNIX"));
            let user = spec
                .userid
                .map(dec)
                .unwrap_or_else(|| String::from("alice"));
            let _ = write!(line, "{sp}, {cp} : USERID : {os} : {user}\r\n");
        }
    } else {
        let _ = write!(line, "{sp}, {cp}\r\n");
    }

    let mut out = Vec::with_capacity(line.len() + payload_bytes.len());
    out.extend_from_slice(line.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
