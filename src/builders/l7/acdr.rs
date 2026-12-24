//! AudioCodes Debug Recording (`acdr`) wire payload builder.
//!
//! Standard: AudioCodes Debug Recording.

use crate::ast::AcdrSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `acdr` wire payload from `spec` and `payload_bytes`.
pub fn build_acdr_payload(
    _ctx: &WireContext<'_>,
    spec: &AcdrSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(26 + payload_bytes.len());
    body.push(spec.version.unwrap_or(0));
    body.extend_from_slice(&spec.timestamp.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.srcid.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.dstid.unwrap_or(0).to_be_bytes());
    body.push(spec.extradata.unwrap_or(0));
    body.push(spec.tracepoint.unwrap_or(0));
    body.push(spec.mediatype.unwrap_or(0));
    body.extend_from_slice(&spec.ploffset.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.channel.unwrap_or(0).to_be_bytes());
    if let Some(ref tb) = spec.tracebody {
        body.extend_from_slice(tb);
    } else {
        body.resize(26, 0);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
