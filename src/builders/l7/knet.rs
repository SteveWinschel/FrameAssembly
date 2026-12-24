//! kNet Realtime Networking (`knet`) wire payload builder.
//!
//! Standard: kNet Specification.

use crate::ast::KnetSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Default zero-modifier `knet` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0; 6];

/// Builds a `knet` wire payload from `spec` and `payload_bytes`.
pub fn build_knet_payload(
    _ctx: &WireContext<'_>,
    spec: &KnetSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut flags = spec.flags.unwrap_or(0);
    if spec.inorder {
        flags |= 0x01;
    }
    if spec.reliable {
        flags |= 0x02;
    }
    let mut msg = 0u8;
    if spec.ping {
        msg = 1;
    }
    if spec.pong {
        msg = 2;
    }
    if spec.disconnect {
        msg = 3;
    }
    let pktid = spec.pktid.unwrap_or(0);
    let msgid = spec.msgid.unwrap_or(0);
    let contentid = spec.contentid.unwrap_or(0);

    if flags == 0 && msg == 0 && pktid == 0 && msgid == 0 && contentid == 0 && spec.body.is_none() {
        let mut out = Vec::with_capacity(6 + payload_bytes.len());
        out.extend_from_slice(DEFAULT_BODY);
        if !payload_bytes.is_empty() {
            out.extend_from_slice(payload_bytes);
        }
        return out;
    }
    let mut body = Vec::with_capacity(10 + payload_bytes.len());
    body.push(flags);
    body.push(msg);
    body.extend_from_slice(&pktid.to_be_bytes());
    body.extend_from_slice(&msgid.to_be_bytes());
    body.extend_from_slice(&contentid.to_be_bytes());
    if let Some(ref b) = spec.body {
        body.extend_from_slice(b);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
