//! ISO 9542 End System to Intermediate System (ES-IS) (`esis`) Layer 2 wire builder.
//!
//! Standard: ISO/IEC 9542 / RFC 995.

use crate::ast::EsisSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `esis` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_esis_frame(
    ctx: &WireContext<'_>,
    spec: &EsisSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let nlpid = spec.nlpid.unwrap_or(0x82);
    let ver = spec.version.unwrap_or(1);
    let res = spec.reserved.unwrap_or(0);
    let mut pdutype = spec.pdutype.unwrap_or(2);
    if spec.esh == Some(true) {
        pdutype = 2;
    }
    if spec.ish == Some(true) {
        pdutype = 4;
    }
    if spec.rd == Some(true) {
        pdutype = 6;
    }
    let holdtime = spec.holdtime.unwrap_or(60);
    let checksum = spec.checksum.unwrap_or(0);
    let numaddrs = spec.numaddrs.unwrap_or(1);
    let nsap = spec
        .nsap
        .as_deref()
        .unwrap_or(&[0x49, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01]);
    let mut pdu = Vec::with_capacity(32);
    pdu.push(nlpid);
    pdu.push(0);
    pdu.push(ver);
    pdu.push(res);
    pdu.push(pdutype);
    pdu.extend_from_slice(&holdtime.to_be_bytes());
    pdu.extend_from_slice(&checksum.to_be_bytes());
    if pdutype == 6 {
        pdu.push(nsap.len() as u8);
        pdu.extend_from_slice(nsap);
        let snpa = spec.snpa.unwrap_or([0; 6]);
        pdu.push(6);
        pdu.extend_from_slice(&snpa);
    } else if pdutype == 4 {
        pdu.push(nsap.len() as u8);
        pdu.extend_from_slice(nsap);
    } else {
        pdu.push(numaddrs);
        pdu.push(nsap.len() as u8);
        pdu.extend_from_slice(nsap);
    }
    pdu[1] = spec.hdrlen.unwrap_or(pdu.len() as u8);
    let mut body = Vec::with_capacity(3 + pdu.len() + payload_bytes.len());
    body.extend_from_slice(&[0xFE, 0xFE, 0x03]);
    body.extend_from_slice(&pdu);
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        body.len() as u16,
        &body,
    ))
}
