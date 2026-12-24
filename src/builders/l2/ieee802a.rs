//! IEEE 802a OUI Extended EtherType (`ieee802a`) Layer 2 wire builder.
//!
//! Standard: IEEE Std 802a-2003 / IEEE 802 OUI Extended EtherType.

use crate::ast::Ieee802aSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `ieee802a` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_ieee802a_frame(
    ctx: &WireContext<'_>,
    spec: &Ieee802aSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let pid = spec.pid.unwrap_or(1);
    let padbyte = spec.padbyte.unwrap_or(0xAA);
    let has_meta = spec.tag.is_some()
        || spec.seqno.is_some()
        || spec.flags.is_some()
        || spec.version.is_some()
        || spec.priority.is_some();
    let mut body = Vec::with_capacity(64 + payload_bytes.len());
    if let Some(oui) = spec.oui.as_deref() {
        for i in 0..3 {
            body.push(oui.get(i).copied().unwrap_or(0));
        }
    } else {
        body.extend_from_slice(&[0x00, 0x00, 0x5E]);
    }
    body.extend_from_slice(&pid.to_be_bytes());
    if let Some(b) = spec.body.as_deref() {
        body.extend_from_slice(b);
    } else if has_meta {
        body.extend_from_slice(&spec.tag.unwrap_or(0).to_be_bytes());
        body.extend_from_slice(&spec.seqno.unwrap_or(0).to_be_bytes());
        body.push(spec.flags.unwrap_or(0));
        body.push(spec.version.unwrap_or(0));
        body.push(spec.priority.unwrap_or(0));
        let target = 5usize + usize::from(spec.bodylen.unwrap_or(41));
        if body.len() < target {
            body.resize(target, padbyte);
        }
    } else {
        let blen = usize::from(spec.bodylen.unwrap_or(41));
        body.resize(5 + blen, padbyte);
    }
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x88B7,
        &body,
    ))
}
