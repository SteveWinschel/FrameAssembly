//! ISO 8583-1 Financial Card Message (`iso8583`) Layer 7 wire payload builder.
//!
//! Standard: ISO 8583-1 (Financial Transaction Card Originated Messages).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Iso8583Spec;
use crate::builders::WireContext;

/// Builds an `iso8583` length-prefixed wire payload from `spec` and `payload_bytes`.
pub fn build_iso8583_payload(
    _ctx: &WireContext<'_>,
    spec: &Iso8583Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mti = spec.mti.unwrap_or("0200");
    let bitmap1 = spec.bitmap1.unwrap_or("0000000000000000");
    let bitmap2 = spec.bitmap2.unwrap_or("");
    let fields = spec
        .fields
        .map(|raw| crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)));
    let fields_bytes = fields.as_deref().map_or(&[][..], str::as_bytes);
    let msg_len = mti
        .len()
        .saturating_add(bitmap1.len())
        .saturating_add(bitmap2.len())
        .saturating_add(fields_bytes.len());
    let len_u16 = u16::try_from(msg_len).unwrap_or(u16::MAX);
    let len_bytes = if spec.bigendian.unwrap_or(false) {
        len_u16.to_be_bytes()
    } else {
        len_u16.to_le_bytes()
    };

    let mut out = Vec::with_capacity(2 + msg_len + payload_bytes.len());
    out.extend_from_slice(&len_bytes);
    out.extend_from_slice(mti.as_bytes());
    out.extend_from_slice(bitmap1.as_bytes());
    out.extend_from_slice(bitmap2.as_bytes());
    out.extend_from_slice(fields_bytes);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
