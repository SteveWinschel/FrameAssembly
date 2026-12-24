//! MikroTik MAC-Telnet (`mactelnet`) wire builder.
//!
//! Standard: MikroTik RouterOS MAC-Telnet (UDP 20561).

use crate::ast::MactelnetSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `mactelnet` wire payload from `spec` and `payload_bytes`.
pub fn build_mactelnet_payload(
    _ctx: &WireContext<'_>,
    spec: &MactelnetSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let ver = spec.version.unwrap_or(1);
    let mut pkttype = spec.pkttype.unwrap_or(0);
    if spec.start == Some(true) {
        pkttype = 0;
    }
    if spec.data == Some(true) {
        pkttype = 1;
    }
    if spec.ackpkt == Some(true) {
        pkttype = 2;
    }
    if spec.endpkt == Some(true) {
        pkttype = 255;
    }
    let srcmac = spec
        .srcmacval
        .unwrap_or([0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]);
    let dstmac = spec
        .dstmacval
        .unwrap_or([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let sid = spec.sessionid.unwrap_or(1);
    let ctype = spec.clienttype.unwrap_or(0x0015);
    let counter = spec.counter.unwrap_or(0);
    let mut body = Vec::with_capacity(22 + payload_bytes.len());
    body.push(ver);
    body.push(pkttype);
    body.extend_from_slice(&srcmac);
    body.extend_from_slice(&dstmac);
    body.extend_from_slice(&sid.to_be_bytes());
    body.extend_from_slice(&ctype.to_be_bytes());
    body.extend_from_slice(&counter.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
