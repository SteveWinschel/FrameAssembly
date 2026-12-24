//! Cisco Port Aggregation Protocol (PAgP) (`pagp`) Layer 2 wire builder.
//!
//! Standard: Cisco PAgP Protocol (SNAP 00:00:0C PID 0x0104).

use crate::ast::PagpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Default zero-modifier `pagp` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x01, 0x04, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `pagp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_pagp_frame(
    ctx: &WireContext<'_>,
    spec: &PagpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(111 + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(v) = spec.version {
        body[8] = v;
    }
    if let Some(v) = spec.pdutype {
        body[9] = v;
    }
    if let Some(v) = spec.flags {
        body[10] = v;
    }
    if let Some(m) = spec.localdevid {
        body[11..17].copy_from_slice(&m);
    }
    if let Some(v) = spec.locallearn {
        body[17..19].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.localprio {
        body[19] = v;
    }
    if let Some(v) = spec.localif {
        body[20] = v;
    }
    if let Some(v) = spec.localgroup {
        body[21..25].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(m) = spec.partnerdevid {
        body[25..31].copy_from_slice(&m);
    }
    if let Some(v) = spec.partnergroup {
        body[31..35].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.partnerif {
        body[35] = v;
    }
    if let Some(v) = spec.agport {
        body[36..38].copy_from_slice(&v.to_be_bytes());
    }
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
