//! LISP Reliable Transport (TCP) (`lisptcp`) Layer 3 wire payload builder.
//!
//! Standard: draft-ietf-lisp-pubsub / RFC 9301 LISP Reliable Transport (TCP 4342).

use alloc::vec::Vec;

use crate::ast::LisptcpSpec;
use crate::builders::WireContext;

/// Builds a `lisptcp` wire payload from `spec` and `payload_bytes`.
pub fn build_lisptcp_payload(
    _ctx: &WireContext<'_>,
    spec: &LisptcpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let msgtype = spec.msgtype.unwrap_or(1);
    let msgid = spec.msgid.unwrap_or(1);
    let mut body = Vec::with_capacity(12 + payload_bytes.len());
    body.extend_from_slice(&msgtype.to_be_bytes());
    body.extend_from_slice(&12u16.to_be_bytes());
    body.extend_from_slice(&msgid.to_be_bytes());
    body.extend_from_slice(&0x9FAC_ADE9u32.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
