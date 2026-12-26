//! AppleTalk Name Binding Protocol (over UDP) (`atnbp`) Layer 7 wire payload builder.
//!
//! Standard: Inside AppleTalk 2nd Ed. (NBP over UDP/DDP).

use alloc::vec::Vec;

use crate::ast::AtnbpSpec;
use crate::builders::WireContext;

/// Appends a length-prefixed AppleTalk NBP string (capped at 31 bytes) to `out`.
fn push_pstr(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = bytes.len().min(31);
    out.push(u8::try_from(len).unwrap_or(31));
    if let Some(sl) = bytes.get(..len) {
        out.extend_from_slice(sl);
    }
}

/// Builds an `atnbp` wire payload from `spec` and `payload_bytes`.
pub fn build_atnbp_payload(
    _ctx: &WireContext<'_>,
    spec: &AtnbpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let op = spec.op.unwrap_or(2) & 0x0F;
    let count = spec.count.unwrap_or(1) & 0x0F;
    let mut body = Vec::with_capacity(32 + payload_bytes.len());
    body.push((op << 4) | count);
    body.push(spec.tid.unwrap_or(1));
    body.extend_from_slice(&spec.net.unwrap_or(1).to_be_bytes());
    body.push(spec.node.unwrap_or(1));
    body.push(spec.socket.unwrap_or(2));
    body.push(spec.enumerator.unwrap_or(1));
    push_pstr(&mut body, spec.object.unwrap_or("="));
    push_pstr(&mut body, spec.objtype.unwrap_or("="));
    push_pstr(&mut body, spec.zone.unwrap_or("*"));
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
