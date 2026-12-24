//! Aruba Discovery Protocol (ADP) (`arubaadp`) wire builder.
//!
//! Standard: Aruba ADP (UDP 8200).

use crate::ast::ArubaadpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Builds a `arubaadp` wire payload from `spec` and `payload_bytes`.
pub fn build_arubaadp_payload(
    _ctx: &WireContext<'_>,
    spec: &ArubaadpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let ver = spec.version.unwrap_or(2);
    let mut opcode = spec.opcode.unwrap_or(1);
    if spec.request == Some(true) {
        opcode = 1;
    }
    if spec.reply == Some(true) {
        opcode = 2;
    }
    let flags = spec.flags.unwrap_or(0);
    let seqno = spec.seqno.unwrap_or(0);
    let apmac = spec.apmac.unwrap_or([0; 6]);
    let mut extra = Vec::with_capacity(32);
    if let Some(IpAddr::V4(v4)) = spec.switchip {
        extra.extend_from_slice(&v4.octets());
    }
    if let Some(dom) = spec.domain {
        extra.push(dom.len() as u8);
        extra.extend_from_slice(dom.as_bytes());
    }
    let length = spec.length.unwrap_or(extra.len() as u16);
    let mut body = Vec::with_capacity(14 + extra.len() + payload_bytes.len());
    body.push(ver);
    body.push(opcode);
    body.extend_from_slice(&length.to_be_bytes());
    body.extend_from_slice(&flags.to_be_bytes());
    body.extend_from_slice(&seqno.to_be_bytes());
    body.extend_from_slice(&apmac);
    body.extend_from_slice(&extra);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
