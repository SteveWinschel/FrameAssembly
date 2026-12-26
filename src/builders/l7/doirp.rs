//! Digital Object Identifier Resolution Protocol (`doirp`) Layer 7 wire payload builder.
//!
//! Standard: RFC 3652 Handle System / DONA DO-IRP (UDP/TCP 2641).

use alloc::vec::Vec;

use crate::ast::DoirpSpec;
use crate::builders::WireContext;

/// Builds a `doirp` wire payload from `spec` and `payload_bytes`.
pub fn build_doirp_payload(
    _ctx: &WireContext<'_>,
    spec: &DoirpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let body_bytes = spec.body.as_deref().unwrap_or(&[]);
    let body_len = u32::try_from(body_bytes.len()).unwrap_or(u32::MAX);
    let msglen = spec
        .msglen
        .unwrap_or_else(|| 24u32.saturating_add(body_len));

    let mut out = Vec::with_capacity(44 + body_bytes.len() + payload_bytes.len());
    // 20-byte RFC 3652 Message Envelope.
    out.push(spec.majver.unwrap_or(2));
    out.push(spec.minver.unwrap_or(1));
    out.extend_from_slice(&spec.msgflags.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.sessionid.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.reqid.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.seqno.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&msglen.to_be_bytes());
    // 24-byte RFC 3652 Message Header.
    out.extend_from_slice(&spec.opcode.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.respcode.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.opflag.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.siteinfover.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&[0x00; 4]);
    out.extend_from_slice(&body_len.to_be_bytes());
    out.extend_from_slice(body_bytes);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
