//! Nasdaq SoupTCP v2.0 (`nasdaqsoup`) Layer 7 wire payload builder.
//!
//! Standard: Nasdaq SoupTCP Version 2.0 Specification (LF-terminated ASCII).

use alloc::vec::Vec;

use crate::ast::NasdaqsoupSpec;
use crate::builders::WireContext;

/// Appends `value` left-aligned and ASCII-space-padded/truncated to exactly `width` bytes.
fn push_fixed(out: &mut Vec<u8>, value: &str, width: usize) {
    let bytes = value.as_bytes();
    let n = bytes.len().min(width);
    out.extend_from_slice(&bytes[..n]);
    for _ in n..width {
        out.push(b' ');
    }
}

/// Builds a `nasdaqsoup` wire payload from `spec` and `payload_bytes`.
pub fn build_nasdaqsoup_payload(
    _ctx: &WireContext<'_>,
    spec: &NasdaqsoupSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mt = spec
        .msgtype
        .and_then(|s| s.as_bytes().first().copied())
        .unwrap_or(b'H');
    let mut body = Vec::with_capacity(40 + payload_bytes.len());
    body.push(mt);
    match mt {
        b'H' | b'R' | b'Z' => {}
        b'L' => {
            push_fixed(&mut body, spec.username.unwrap_or(""), 6);
            push_fixed(&mut body, spec.password.unwrap_or(""), 10);
            push_fixed(&mut body, spec.session.unwrap_or(""), 10);
            push_fixed(&mut body, spec.seqnum.unwrap_or(""), 10);
        }
        b'A' => {
            push_fixed(&mut body, spec.session.unwrap_or(""), 10);
            push_fixed(&mut body, spec.seqnum.unwrap_or(""), 10);
        }
        b'J' => {
            let code = spec
                .rejectcode
                .and_then(|s| s.as_bytes().first().copied())
                .unwrap_or(b'A');
            body.push(code);
        }
        _ => {
            body.extend_from_slice(spec.text.unwrap_or("").as_bytes());
        }
    }
    body.push(0x0A);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
