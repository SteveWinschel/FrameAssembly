//! 29West LBM Stateful Resolution Service (`lbmsrs`) Layer 7 wire payload builder.
//!
//! Standard: Informatica Ultra Messaging SRS (RSocket framing over TCP).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::LbmsrsSpec;
use crate::builders::WireContext;

/// Builds an `lbmsrs` RSocket-framed wire payload from `spec` and `payload_bytes`.
pub fn build_lbmsrs_payload(
    _ctx: &WireContext<'_>,
    spec: &LbmsrsSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let streamid = spec.streamid.unwrap_or(0);
    let frametype = u16::from(spec.frametype.unwrap_or(3) & 0x3F);
    let flags = spec.flags.unwrap_or(0) & 0x03FF;
    let lastpos = spec.lastpos.unwrap_or(0);
    let has_srs = spec.msgid.is_some()
        || spec.clientid.is_some()
        || spec.domainid.is_some()
        || spec.metadata.is_some();

    let mut frame = Vec::with_capacity(if has_srs { 48 } else { 14 });
    frame.extend_from_slice(&streamid.to_be_bytes());
    frame.extend_from_slice(&((frametype << 10) | flags).to_be_bytes());
    frame.extend_from_slice(&lastpos.to_be_bytes());
    if has_srs {
        frame.extend_from_slice(&spec.msgid.unwrap_or(0).to_be_bytes());
        frame.extend_from_slice(&spec.clientid.unwrap_or(0).to_be_bytes());
        frame.extend_from_slice(&spec.domainid.unwrap_or(0).to_be_bytes());
        let meta = spec
            .metadata
            .map(|raw| crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)));
        let mbytes = meta.as_deref().map_or(&[][..], str::as_bytes);
        let mlen = mbytes.len().min(255);
        frame.push(u8::try_from(mlen).unwrap_or(255));
        frame.extend_from_slice(&mbytes[..mlen]);
    }

    let len_be = u32::try_from(frame.len())
        .unwrap_or(0x00FF_FFFF)
        .to_be_bytes();
    let mut out = Vec::with_capacity(3 + frame.len() + payload_bytes.len());
    out.extend_from_slice(&len_be[1..4]);
    out.extend_from_slice(&frame);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
