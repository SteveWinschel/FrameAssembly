//! Nasdaq OUCH Order Entry (`ouch`) Layer 7 wire payload builder.
//!
//! Standard: Nasdaq OUCH 4.2 Protocol Specification.

use alloc::vec::Vec;

use crate::ast::OuchSpec;
use crate::builders::WireContext;

/// Appends an ASCII string left-aligned and space-padded/truncated to `width` bytes.
fn push_space_padded(out: &mut Vec<u8>, s: &str, width: usize) {
    let b = s.as_bytes();
    let n = b.len().min(width);
    out.extend_from_slice(&b[..n]);
    for _ in n..width {
        out.push(b' ');
    }
}

/// Returns the first ASCII byte of `opt`, or `default` if unset or empty.
fn first_byte(opt: Option<&str>, default: u8) -> u8 {
    opt.and_then(|s| s.as_bytes().first().copied())
        .unwrap_or(default)
}

/// Builds a `ouch` wire payload from `spec` and `payload_bytes`.
pub fn build_ouch_payload(
    _ctx: &WireContext<'_>,
    spec: &OuchSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(50 + payload_bytes.len());
    body.push(first_byte(spec.msgtype, b'O'));
    push_space_padded(&mut body, spec.ordertoken.unwrap_or("00000000000001"), 14);
    body.push(first_byte(spec.buysell, b'B'));
    body.extend_from_slice(&spec.shares.unwrap_or(100).to_be_bytes());
    push_space_padded(&mut body, spec.stock.unwrap_or("AAPL"), 8);
    body.extend_from_slice(&spec.price.unwrap_or(1_000_000).to_be_bytes());
    body.extend_from_slice(&spec.tif.unwrap_or(99_999).to_be_bytes());
    push_space_padded(&mut body, spec.firm.unwrap_or(""), 4);
    body.push(first_byte(spec.display, b'Y'));
    body.push(first_byte(spec.capacity, b'N'));
    body.push(first_byte(spec.iso, b' '));
    body.extend_from_slice(b"ON");
    body.extend_from_slice(&spec.minqty.unwrap_or(0).to_be_bytes());
    body.push(first_byte(spec.crosstype, b'N'));
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
