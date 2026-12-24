//! Cannelloni CAN-over-UDP (`cannelloni`) Layer 7 wire payload builder.
//!
//! Standard: Cannelloni Open Spec (<https://github.com/mguentner/cannelloni>).

use alloc::vec::Vec;

use crate::ast::CannelloniSpec;
use crate::builders::WireContext;

/// Default classic CAN frame data bytes.
const DEFAULT_CAN_DATA: &[u8] = &[0xDE, 0xAD, 0xBE, 0xEF];

/// Builds a `cannelloni` wire payload from `spec` and `payload_bytes`.
pub fn build_cannelloni_payload(
    _ctx: &WireContext<'_>,
    spec: &CannelloniSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let canver = spec.canver.unwrap_or(2);
    let opcode = spec.opcode.unwrap_or(0);
    let seqno = spec.seqno.unwrap_or(1);
    let count = spec.count.unwrap_or(1);
    let canid = spec.canid.unwrap_or(0x0123);
    let candata = spec.candata.as_deref().unwrap_or(DEFAULT_CAN_DATA);
    let canlen = spec
        .canlen
        .unwrap_or_else(|| u8::try_from(candata.len()).unwrap_or(64));
    let canflags = spec.canflags.unwrap_or(0);

    let mut body = Vec::with_capacity(11 + candata.len() + payload_bytes.len());
    body.push(canver);
    body.push(opcode);
    body.push(seqno);
    body.extend_from_slice(&count.to_be_bytes());
    if count > 0 {
        body.extend_from_slice(&canid.to_be_bytes());
        if canflags != 0 {
            body.push(canlen | 0x80);
            body.push(canflags);
        } else {
            body.push(canlen);
        }
        body.extend_from_slice(candata);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
