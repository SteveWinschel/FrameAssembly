//! Juniper NetScreen Redundancy Protocol (0x8133) (`nsrp`) Layer 2 wire builder.
//!
//! Standard: Juniper ScreenOS NSRP (EtherType 0x8133).

use alloc::vec::Vec;

use crate::ast::NsrpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `nsrp` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds an `nsrp` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_nsrp_frame(
    ctx: &WireContext<'_>,
    spec: &NsrpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(v) = spec.version {
        body[0] = v;
    }
    if let Some(v) = spec.msgtype {
        body[1] = v;
    }
    if let Some(v) = spec.clusterid {
        body[2] = v;
    }
    if let Some(v) = spec.vsdgrp {
        body[3] = v;
    }
    if let Some(v) = spec.memberid {
        body[4] = v;
    }
    if let Some(v) = spec.encflags {
        body[5] = v;
    }
    if let Some(v) = spec.nsrplen {
        body[6..8].copy_from_slice(&v.to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x8133,
        &body,
    ))
}
