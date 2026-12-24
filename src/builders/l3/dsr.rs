//! Dynamic Source Routing (DSR) (`dsr`) wire builder.
//!
//! Standard: RFC 4728.

use crate::ast::DsrSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Builds a `dsr` wire payload from `spec` and `payload_bytes`.
pub fn build_dsr_payload(_ctx: &WireContext<'_>, spec: &DsrSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let nexthdr = spec.nexthdr.unwrap_or(59);
    let flowstate = spec.flowstate.unwrap_or(false);
    let mut opttype = spec.opttype.unwrap_or(1);
    if spec.rreq == Some(true) {
        opttype = 2;
    }
    if spec.rrep == Some(true) {
        opttype = 3;
    }
    if spec.rerr == Some(true) {
        opttype = 4;
    }
    if spec.ackreq == Some(true) {
        opttype = 5;
    }
    if spec.srcrt == Some(true) {
        opttype = 96;
    }
    let reqid = spec.reqid.unwrap_or(1);
    let salvage = spec.salvage.unwrap_or(0) & 0x0F;
    let segleft = spec.segleft.unwrap_or(0) & 0x0F;
    let mut opts = Vec::with_capacity(16);
    if opttype == 2 || spec.targetip.is_some() {
        opts.push(2);
        opts.push(6);
        opts.extend_from_slice(&reqid.to_be_bytes());
        let tip = match spec.targetip {
            Some(IpAddr::V4(v4)) => v4.octets(),
            _ => [10, 0, 0, 2],
        };
        opts.extend_from_slice(&tip);
    } else if opttype == 96 {
        opts.push(96);
        opts.push(2);
        opts.push(salvage << 4);
        opts.push(segleft);
        opts.extend_from_slice(&[0; 4]);
    } else {
        opts.push(opttype);
        opts.push(2);
        opts.extend_from_slice(&[0; 6]);
    }
    let paylen = spec.paylen.unwrap_or(if opttype == 1 && opts.len() == 8 {
        4
    } else {
        opts.len() as u16
    });
    let mut body = Vec::with_capacity(4 + opts.len() + payload_bytes.len());
    body.push(nexthdr);
    body.push(if flowstate { 0x80 } else { 0 });
    body.extend_from_slice(&paylen.to_be_bytes());
    body.extend_from_slice(&opts);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
