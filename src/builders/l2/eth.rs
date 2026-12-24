//! Raw Ethernet II Frame Fallback (`eth`) Layer 2 wire builder.
//!
//! Standard: IEEE 802.3 Ethernet II (default EtherType 0x88B5 IEEE Local Experimental).

use alloc::vec::Vec;

use crate::ast::EthSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `eth` payload (46 zero bytes for 60-byte Ethernet II minimum frame).
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a raw Ethernet II frame with arbitrary EtherType (`0x0600..=0xFFFF`, default `0x88B5`).
pub fn build_eth_frame(
    ctx: &WireContext<'_>,
    spec: &EthSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ethertype = spec.ethertype.unwrap_or(0x88B5);
    let body = if payload_bytes.is_empty() {
        DEFAULT_BODY
    } else {
        payload_bytes
    };
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        ethertype,
        body,
    ))
}
