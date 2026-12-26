//! Monotone Netsync (`netsync`) Layer 7 wire payload builder.
//!
//! Standard: Monotone Netsync Wire Protocol (TCP 5253).

use alloc::vec::Vec;

use crate::ast::NetsyncSpec;
use crate::builders::WireContext;

/// Appends an unsigned LEB128 integer to `out`.
fn push_uleb128(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

/// Appends a 1-byte-length-prefixed UTF-8 string slice (truncated to 255 bytes).
fn push_lstr(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let n = bytes.len().min(255);
    out.push(n as u8);
    out.extend_from_slice(&bytes[..n]);
}

/// Builds a `netsync` wire payload from `spec` and `payload_bytes`.
pub fn build_netsync_payload(
    _ctx: &WireContext<'_>,
    spec: &NetsyncSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(4);
    let command = spec.command.unwrap_or(0);
    let role = spec.role.unwrap_or(0) & 0x7F;
    let compressed = u8::from(spec.compressed.unwrap_or(false)) << 7;
    let level = spec.level.unwrap_or(0);
    let collection = spec.collection.unwrap_or("");
    let keyname = spec.keyname.unwrap_or("");
    let errmsg = spec.errmsg.unwrap_or("");
    let has_data =
        level != 0 || !collection.is_empty() || !keyname.is_empty() || !errmsg.is_empty();
    let mut inner = Vec::new();
    if has_data {
        inner.extend_from_slice(&level.to_be_bytes());
        push_lstr(&mut inner, collection);
        push_lstr(&mut inner, keyname);
        push_lstr(&mut inner, errmsg);
    }
    let size = spec.size.unwrap_or(inner.len() as u32);
    let mut body = Vec::with_capacity(16 + inner.len() + payload_bytes.len());
    body.push(version);
    body.push(command);
    body.push(compressed | role);
    push_uleb128(&mut body, size);
    if has_data {
        body.extend_from_slice(&inner);
    } else {
        body.extend_from_slice(&[0x00, 0x00, 0x00]);
    }
    body.extend_from_slice(&spec.checksum.unwrap_or(0).to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
