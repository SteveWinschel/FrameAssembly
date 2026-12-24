//! Ethernet Configuration Testing Protocol (LOOP/ECTP) (`ectp`) Layer 2 wire builder.
//!
//! Standard: DIX Ethernet v2.0 Section 8 (CTP).

use crate::ast::EctpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `ectp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_ectp_frame(
    ctx: &WireContext<'_>,
    spec: &EctpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let skipcount = spec.skipcount.unwrap_or(0);
    let mut function = spec.function.unwrap_or(2);
    if spec.reply == Some(true) {
        function = 1;
    }
    if spec.forward == Some(true) {
        function = 2;
    }
    let fwdaddr = spec.fwdaddr.unwrap_or([0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]);
    let func2 = spec.func2.unwrap_or(1);
    let receipt = spec.receipt.unwrap_or(1);
    let mut body = Vec::with_capacity(46 + payload_bytes.len());
    body.extend_from_slice(&skipcount.to_le_bytes());
    body.extend_from_slice(&function.to_le_bytes());
    if function == 2 {
        body.extend_from_slice(&fwdaddr);
        if let Some(fwd2) = spec.fwdaddr2 {
            body.extend_from_slice(&2u16.to_le_bytes());
            body.extend_from_slice(&fwd2);
        }
        body.extend_from_slice(&func2.to_le_bytes());
        body.extend_from_slice(&receipt.to_le_bytes());
    } else {
        body.extend_from_slice(&receipt.to_le_bytes());
    }
    if let Some(pat) = spec.pattern.as_deref() {
        body.extend_from_slice(pat);
    } else if let Some(plen) = spec.patlen {
        body.resize(body.len() + usize::from(plen), 0xAA);
    }
    if body.len() < 46 {
        body.resize(46, 0);
    }
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x9000,
        &body,
    ))
}
