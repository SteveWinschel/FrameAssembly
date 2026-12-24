//! DHCP Failover Protocol (`dhcpfo`) wire builder.
//!
//! Standard: draft-ietf-dhc-failover-12 (IANA TCP 647).

use crate::ast::DhcpfoSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `dhcpfo` wire payload from `spec` and `payload_bytes`.
pub fn build_dhcpfo_payload(
    _ctx: &WireContext<'_>,
    spec: &DhcpfoSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut msgtype = spec.msgtype.unwrap_or(1);
    if spec.poolreq == Some(true) {
        msgtype = 1;
    }
    if spec.bndupd == Some(true) {
        msgtype = 3;
    }
    if spec.bndack == Some(true) {
        msgtype = 4;
    }
    if spec.connect == Some(true) {
        msgtype = 5;
    }
    if spec.state == Some(true) {
        msgtype = 10;
    }
    let moff = spec.moff.unwrap_or(12);
    let timeval = spec.timeval.unwrap_or(1);
    let xid = spec.xid.unwrap_or(1);
    let mut body = Vec::with_capacity(28 + payload_bytes.len());
    body.extend_from_slice(&[0, 0]);
    body.push(msgtype);
    body.push(moff);
    body.extend_from_slice(&timeval.to_be_bytes());
    body.extend_from_slice(&xid.to_be_bytes());
    if let Some(mclt) = spec.mclt {
        body.extend_from_slice(&14u16.to_be_bytes());
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&mclt.to_be_bytes());
    }
    if let Some(mu) = spec.maxunacked {
        body.extend_from_slice(&13u16.to_be_bytes());
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&mu.to_be_bytes());
    }
    let length = spec.length.unwrap_or(body.len() as u16);
    body[0..2].copy_from_slice(&length.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
