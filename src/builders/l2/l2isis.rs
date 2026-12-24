//! IS-IS over Ethernet II (EtherType 0x22F4) (`l2isis`) Layer 2 wire builder.
//!
//! Standard: IEEE 802.1aq / RFC 6329 (EtherType 0x22F4).

use alloc::vec::Vec;

use crate::ast::L2isisSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `l2isis` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x83, 0x14, 0x01, 0x00, 0x11, 0x01, 0x00, 0x00, 0x03, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x00,
    0x0A, 0x00, 0x14, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `l2isis` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_l2isis_frame(
    ctx: &WireContext<'_>,
    spec: &L2isisSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(v) = spec.irpd {
        body[0] = v;
    }
    if let Some(v) = spec.hdrlen {
        body[1] = v;
    }
    if let Some(v) = spec.version {
        body[2] = v;
    }
    if let Some(v) = spec.idlen {
        body[3] = v;
    }
    if let Some(v) = spec.pdutype {
        body[4] = v;
    }
    if let Some(v) = spec.circtype {
        body[8] = v;
    }
    if let Some(sid) = spec.sysid.as_deref() {
        let n = sid.len().min(6);
        body[9..9 + n].copy_from_slice(&sid[..n]);
    }
    if let Some(v) = spec.holdtime {
        let b = v.to_be_bytes();
        body[15] = b[0];
        body[16] = b[1];
    }
    if let Some(v) = spec.pdulen {
        let b = v.to_be_bytes();
        body[17] = b[0];
        body[18] = b[1];
    }
    if let Some(v) = spec.localcid {
        body[19] = v;
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x22F4,
        &body,
    ))
}
