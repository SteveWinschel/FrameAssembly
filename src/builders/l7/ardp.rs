//! AllJoyn Reliable Datagram Protocol (ARDP) (`ardp`) wire builder.
//!
//! Standard: AllSeen Alliance AllJoyn ARDP Spec (UDP/TCP 9955).

use crate::ast::ArdpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `ardp` wire payload from `spec` and `payload_bytes`.
pub fn build_ardp_payload(
    _ctx: &WireContext<'_>,
    spec: &ArdpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut flags = spec.flags.unwrap_or(0);
    if spec.synflag == Some(true) {
        flags |= 0x80;
    }
    if spec.ackflag == Some(true) {
        flags |= 0x40;
    }
    if spec.eakflag == Some(true) {
        flags |= 0x20;
    }
    if spec.rstflag == Some(true) {
        flags |= 0x10;
    }
    if spec.nulflag == Some(true) {
        flags |= 0x08;
    }
    let hdrlen = spec.hdrlen.unwrap_or(1);
    let datalen = spec.datalen.unwrap_or(0);
    let seqno = spec.seqno.unwrap_or(0);
    let ackno = spec.ackno.unwrap_or(0);
    let ttlval = spec.ttlval.unwrap_or(0);
    let fcsbuf = spec.fcsbuf.unwrap_or(0);
    let mut body = Vec::with_capacity(22 + payload_bytes.len());
    body.push(flags);
    body.push(hdrlen);
    body.extend_from_slice(&datalen.to_be_bytes());
    body.extend_from_slice(&seqno.to_be_bytes());
    body.extend_from_slice(&ackno.to_be_bytes());
    body.extend_from_slice(&ttlval.to_be_bytes());
    body.extend_from_slice(&fcsbuf.to_be_bytes());
    body.extend_from_slice(&[0, 0, 0, 0]);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
