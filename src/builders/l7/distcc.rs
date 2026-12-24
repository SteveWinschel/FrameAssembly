//! distcc Distributed Compiler Protocol (`distcc`) wire payload builder.
//!
//! Standard: distcc Wire Protocol v1-v3 (IANA TCP 3632).

use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::DistccSpec;
use crate::builders::WireContext;

/// Default zero-modifier `distcc` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x44, 0x49, 0x53, 0x54, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x31, 0x43, 0x44, 0x49, 0x52,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x34, 0x2f, 0x74, 0x6d, 0x70, 0x41, 0x52, 0x47, 0x43,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x31, 0x41, 0x52, 0x47, 0x56, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x33, 0x67, 0x63, 0x63, 0x44, 0x4f, 0x54, 0x49, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x34, 0x61, 0x62, 0x63, 0x64,
];

/// Appends a 4-byte token and 8-hex-digit integer parameter.
fn push_tok_u32(out: &mut Vec<u8>, tok: &[u8; 4], val: u32) {
    out.extend_from_slice(tok);
    let mut buf = alloc::string::String::with_capacity(8);
    let _ = write!(buf, "{val:08x}");
    out.extend_from_slice(buf.as_bytes());
}

/// Appends a 4-byte token, 8-hex-digit byte length, and raw bytes.
fn push_tok_bytes(out: &mut Vec<u8>, tok: &[u8; 4], data: &[u8]) {
    push_tok_u32(out, tok, data.len() as u32);
    out.extend_from_slice(data);
}

/// Builds a `distcc` wire payload from `spec` and `payload_bytes`.
pub fn build_distcc_payload(
    _ctx: &WireContext<'_>,
    spec: &DistccSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == DistccSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut out = Vec::with_capacity(80 + payload_bytes.len());
    let distver = spec.distver.unwrap_or(1);
    if spec.response.unwrap_or(false) {
        push_tok_u32(&mut out, b"DONE", distver);
        push_tok_u32(&mut out, b"STAT", spec.status.unwrap_or(0));
        push_tok_bytes(&mut out, b"SERR", spec.serr.unwrap_or("").as_bytes());
        push_tok_bytes(&mut out, b"SOUT", spec.sout.unwrap_or("").as_bytes());
        push_tok_bytes(&mut out, b"DOTO", spec.doto.as_deref().unwrap_or(&[]));
    } else {
        let cdir = spec.cdir.unwrap_or("/tmp");
        let argv = spec.argv.unwrap_or("gcc");
        let arg1 = spec.arg1.unwrap_or("");
        let arg2 = spec.arg2.unwrap_or("");
        let doti = spec.doti.unwrap_or("abcd");
        let mut count = 1u32;
        if !arg1.is_empty() {
            count += 1;
        }
        if !arg2.is_empty() {
            count += 1;
        }
        let argc = spec.argc.unwrap_or(count);
        push_tok_u32(&mut out, b"DIST", distver);
        push_tok_bytes(&mut out, b"CDIR", cdir.as_bytes());
        push_tok_u32(&mut out, b"ARGC", argc);
        push_tok_bytes(&mut out, b"ARGV", argv.as_bytes());
        if !arg1.is_empty() {
            push_tok_bytes(&mut out, b"ARGV", arg1.as_bytes());
        }
        if !arg2.is_empty() {
            push_tok_bytes(&mut out, b"ARGV", arg2.as_bytes());
        }
        push_tok_bytes(&mut out, b"DOTI", doti.as_bytes());
    }
    out.extend_from_slice(payload_bytes);
    out
}
