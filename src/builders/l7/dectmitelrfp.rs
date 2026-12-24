//! Mitel/Aastra DECT RFP Control (`dectmitelrfp`) wire payload builder.
//!
//! Standard: Mitel/Aastra RFP/OMM Protocol.

use crate::ast::DectmitelrfpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `dectmitelrfp` wire payload from `spec` and `payload_bytes`.
pub fn build_dectmitelrfp_payload(
    _ctx: &WireContext<'_>,
    spec: &DectmitelrfpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut msgtype = 2u16;
    if spec.ctrlack {
        msgtype = 1;
    }
    if spec.nack {
        msgtype = 2;
    }
    if spec.heartbeat {
        msgtype = 3;
    }
    if let Some(m) = spec.msgtype {
        msgtype = m;
    }
    let msglen = spec.msglen.unwrap_or(2);
    let version = spec.version.unwrap_or(0);
    let callid = spec.callid.unwrap_or(0);
    let rejectreason = spec.rejectreason.unwrap_or(0);
    let rfpid = spec.rfpid.unwrap_or(0);

    let mut body = Vec::with_capacity(26 + payload_bytes.len());
    body.extend_from_slice(&msgtype.to_be_bytes());
    body.extend_from_slice(&msglen.to_be_bytes());
    body.extend_from_slice(&version.to_be_bytes());
    body.extend_from_slice(&callid.to_be_bytes());
    body.extend_from_slice(&rejectreason.to_be_bytes());
    body.extend_from_slice(&rfpid.to_be_bytes());
    body.resize(26, 0);
    if let Some(ref b) = spec.body {
        body.extend_from_slice(b);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
