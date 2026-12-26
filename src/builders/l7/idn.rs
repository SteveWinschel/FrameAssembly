//! ILDA Digital Network (`idn`) Layer 7 wire payload builder.
//!
//! Standard: ILDA Digital Network Stream Specification (IDN-Hello, UDP 7255).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::IdnSpec;
use crate::builders::WireContext;

/// Builds an `idn` wire payload from `spec` and `payload_bytes`.
pub fn build_idn_payload(
    _ctx: &WireContext<'_>,
    spec: &IdnSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let command = spec.command.unwrap_or(0x10);
    let flags = spec.flags.unwrap_or(0);
    let sequence = spec.sequence.unwrap_or(1);
    let has_channel = spec.totalsize.is_some()
        || spec.channelid.is_some()
        || spec.chunktype.is_some()
        || spec.timestamp.is_some()
        || spec.serviceid.is_some()
        || spec.servicemode.is_some();

    let mut out = Vec::with_capacity(34 + payload_bytes.len());
    out.push(command);
    out.push(flags);
    out.extend_from_slice(&sequence.to_be_bytes());
    if has_channel {
        out.extend_from_slice(&spec.totalsize.unwrap_or(0).to_be_bytes());
        out.push(spec.channelid.unwrap_or(0) & 0x3F);
        out.push(spec.chunktype.unwrap_or(0));
        out.extend_from_slice(&spec.timestamp.unwrap_or(0).to_be_bytes());
        out.push(spec.serviceid.unwrap_or(0));
        out.push(spec.servicemode.unwrap_or(0));
    }
    if let Some(raw_name) = spec.unitname {
        let dec =
            crate::parser::unescape_string(raw_name).unwrap_or_else(|_| String::from(raw_name));
        let mut buf = [0u8; 20];
        let bytes = dec.as_bytes();
        let n = bytes.len().min(20);
        buf[..n].copy_from_slice(&bytes[..n]);
        out.extend_from_slice(&buf);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
