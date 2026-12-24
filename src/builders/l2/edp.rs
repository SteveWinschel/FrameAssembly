//! Extreme Discovery Protocol (EDP) (`edp`) Layer 2 wire builder.
//!
//! Standard: Extreme Networks EDP (SNAP 00:E0:2B PID 0x00BB).

use crate::ast::EdpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Builds a `edp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_edp_frame(
    ctx: &WireContext<'_>,
    spec: &EdpSpec<'_>,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ver = spec.version.unwrap_or(1);
    let res = spec.reserved.unwrap_or(0);
    let seqnum = spec.seqnum.unwrap_or(1);
    let sysmac = spec.sysmac.unwrap_or([0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]);
    let mut edp = Vec::with_capacity(64);
    edp.push(ver);
    edp.push(res);
    edp.extend_from_slice(&0u16.to_be_bytes());
    edp.extend_from_slice(&seqnum.to_be_bytes());
    edp.extend_from_slice(&[0, 0]);
    edp.extend_from_slice(&[0, 0]);
    edp.extend_from_slice(&sysmac);
    if let Some(s) = spec.display {
        let b = s.as_bytes();
        edp.push(0x80);
        edp.push(0x01);
        edp.extend_from_slice(&((b.len() + 4) as u16).to_be_bytes());
        edp.extend_from_slice(b);
    }
    if let Some(s) = spec.info {
        let b = s.as_bytes();
        edp.push(0x80);
        edp.push(0x02);
        edp.extend_from_slice(&((b.len() + 4) as u16).to_be_bytes());
        edp.extend_from_slice(b);
    }
    if spec.vlanname.is_some() || spec.vlantag.is_some() {
        let name = spec.vlanname.unwrap_or("").as_bytes();
        let tag = spec.vlantag.unwrap_or(0);
        edp.push(0x80);
        edp.push(0x05);
        edp.extend_from_slice(&((name.len() + 6) as u16).to_be_bytes());
        edp.extend_from_slice(&tag.to_be_bytes());
        edp.extend_from_slice(name);
    }
    if let Some(IpAddr::V4(v4)) = spec.esrpip {
        edp.push(0x80);
        edp.push(0x08);
        edp.extend_from_slice(&8u16.to_be_bytes());
        edp.extend_from_slice(&v4.octets());
    }
    if spec.nulltlv == Some(true) {
        edp.extend_from_slice(&[0x80, 0x99, 0x00, 0x04]);
    }
    let length = spec.length.unwrap_or(edp.len() as u16);
    edp[2..4].copy_from_slice(&length.to_be_bytes());
    let csum = spec
        .checksum
        .unwrap_or_else(|| crate::builders::carriers::internet_checksum(&edp));
    edp[6..8].copy_from_slice(&csum.to_be_bytes());
    let mut body = Vec::with_capacity(8 + edp.len() + payload_bytes.len());
    body.extend_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0xE0, 0x2B, 0x00, 0xBB]);
    body.extend_from_slice(&edp);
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
