//! IEEE 1905.1a Hybrid Home Networking (`ieee1905`) Layer 2 wire builder.
//!
//! Standard: IEEE Std 1905.1-2013 / Wi-Fi EasyMesh.

use crate::ast::Ieee1905Spec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `ieee1905` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_ieee1905_frame(
    ctx: &WireContext<'_>,
    spec: &Ieee1905Spec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ver = spec.version.unwrap_or(0);
    let res = spec.reserved.unwrap_or(0);
    let mut msgtype = spec.msgtype.unwrap_or(0);
    if spec.discovery == Some(true) {
        msgtype = 0x0000;
    }
    if spec.query == Some(true) {
        msgtype = 0x0002;
    }
    let msgid = spec.msgid.unwrap_or(1);
    let fragid = spec.fragid.unwrap_or(0);
    let lastfrag = spec.lastfrag.unwrap_or(true);
    let relayed = spec.relayed.unwrap_or(false);
    let flags = (u8::from(lastfrag) << 7) | (u8::from(relayed) << 6);
    let mut body = Vec::with_capacity(48 + payload_bytes.len());
    body.push(ver);
    body.push(res);
    body.extend_from_slice(&msgtype.to_be_bytes());
    body.extend_from_slice(&msgid.to_be_bytes());
    body.push(fragid);
    body.push(flags);
    if let Some(mac) = spec.almac {
        body.push(1);
        body.extend_from_slice(&6u16.to_be_bytes());
        body.extend_from_slice(&mac);
    }
    if let Some(mac) = spec.macaddr {
        body.push(2);
        body.extend_from_slice(&6u16.to_be_bytes());
        body.extend_from_slice(&mac);
    }
    if let Some(oui) = spec.vendoroui.as_deref() {
        body.push(11);
        body.extend_from_slice(&(oui.len() as u16).to_be_bytes());
        body.extend_from_slice(oui);
    }
    body.extend_from_slice(&[0, 0, 0]);
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x893A,
        &body,
    ))
}
