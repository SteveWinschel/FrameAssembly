//! LIFX LAN Protocol (`lifx`) Layer 7 wire payload builder.
//!
//! Standard: LIFX LAN Protocol Specification (<https://lan.developer.lifx.com/docs/packet-contents>).

use alloc::vec::Vec;

use crate::ast::LifxSpec;
use crate::builders::WireContext;

/// Builds a `lifx` wire payload from `spec` and `payload_bytes`.
pub fn build_lifx_payload(
    _ctx: &WireContext<'_>,
    spec: &LifxSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let origin = spec.origin.unwrap_or(0) & 0x03;
    let tagged = spec.tagged.unwrap_or(true);
    let addressable = spec.addressable.unwrap_or(true);
    let protocol = spec.protocol.unwrap_or(1024) & 0x0FFF;
    let source = spec.source.unwrap_or(1);
    let mut target = [0u8; 8];
    if let Some(src) = spec.target.as_deref() {
        let n = src.len().min(8);
        target[..n].copy_from_slice(&src[..n]);
    }
    let resreq = spec.resreq.unwrap_or(false);
    let ackreq = spec.ackreq.unwrap_or(false);
    let seqno = spec.seqno.unwrap_or(1);
    let msgtype = spec.msgtype.unwrap_or(2);
    let msgdata = spec.msgdata.as_deref().unwrap_or(&[]);

    let size = u16::try_from(36usize.saturating_add(msgdata.len())).unwrap_or(u16::MAX);
    let frame_opts = (u16::from(origin) << 14)
        | (u16::from(tagged) << 13)
        | (u16::from(addressable) << 12)
        | protocol;
    let ack_res = u8::from(resreq) | (u8::from(ackreq) << 1);

    let mut out = Vec::with_capacity(36 + msgdata.len() + payload_bytes.len());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&frame_opts.to_le_bytes());
    out.extend_from_slice(&source.to_le_bytes());
    out.extend_from_slice(&target);
    out.extend_from_slice(&[0u8; 6]);
    out.push(ack_res);
    out.push(seqno);
    out.extend_from_slice(&[0u8; 8]);
    out.extend_from_slice(&msgtype.to_le_bytes());
    out.extend_from_slice(&[0u8; 2]);
    out.extend_from_slice(msgdata);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
