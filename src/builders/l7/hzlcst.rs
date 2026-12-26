//! Hazelcast Wire Protocol (`hzlcst`) Layer 7 wire payload builder.
//!
//! Standard: Hazelcast Binary Wire Protocol Specification (TCP 5701).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::HzlcstSpec;
use crate::builders::WireContext;

/// Minimum fixed Hazelcast frame length matching `DEFAULT_BODY`.
pub(crate) const MIN_FRAME_LEN: usize = 50;

/// Builds an `hzlcst` wire payload from `spec` and `payload_bytes`.
pub fn build_hzlcst_payload(
    _ctx: &WireContext<'_>,
    spec: &HzlcstSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let keylen = spec.keylen.unwrap_or(0);
    let vallen = spec.vallen.unwrap_or(0);
    let blockid = spec.blockid.unwrap_or(0);
    let threadid = spec.threadid.unwrap_or(0);
    let version = spec.version.unwrap_or(1);
    let operation = spec.operation.unwrap_or(1);
    let flags = spec.flags.unwrap_or(0);
    let callid = spec.callid.unwrap_or(0);
    let resptype = spec.resptype.unwrap_or(0);
    let mapname = spec
        .mapname
        .map(|raw| crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)));
    let map_bytes = mapname.as_deref().map_or(&[][..], str::as_bytes);
    let map_len = map_bytes.len().min(255);

    let mut out = Vec::with_capacity(MIN_FRAME_LEN.max(32 + map_len) + payload_bytes.len());
    out.extend_from_slice(&keylen.to_be_bytes());
    out.extend_from_slice(&vallen.to_be_bytes());
    out.extend_from_slice(&blockid.to_be_bytes());
    out.extend_from_slice(&threadid.to_be_bytes());
    out.push(version);
    out.push(operation);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&callid.to_be_bytes());
    out.push(resptype);
    out.push(u8::try_from(map_len).unwrap_or(255));
    out.extend_from_slice(&map_bytes[..map_len]);
    if out.len() < MIN_FRAME_LEN {
        out.resize(MIN_FRAME_LEN, 0);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
