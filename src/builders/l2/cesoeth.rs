//! MEF 8 Circuit Emulation Service over Ethernet (CESoETH) (`cesoeth`) Layer 2 wire builder.
//!
//! Standard: MEF 8 Implementation Agreement.

use crate::ast::CesoethSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Default zero-modifier `cesoeth` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01, 0xaa, 0xaa, 0xaa, 0xaa,
];

/// Builds a `cesoeth` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_cesoeth_frame(
    ctx: &WireContext<'_>,
    spec: &CesoethSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ecid = spec.ecid.unwrap_or(1) & 0x000F_FFFF;
    let res = spec.reserved.unwrap_or(0) & 0x0FFF;
    let lbit = u8::from(spec.lbit.unwrap_or(false));
    let rbit = u8::from(spec.rbit.unwrap_or(false));
    let mbit = spec.mbit.unwrap_or(0) & 0x03;
    let frg = spec.frg.unwrap_or(0) & 0x03;
    let pat = spec.pattern.as_deref().unwrap_or(&[0xAA, 0xAA, 0xAA, 0xAA]);
    let paylen = spec.paylen.unwrap_or(pat.len() as u16);
    let cwlen = spec.cwlen.unwrap_or(4) & 0x3F;
    let cwseq = spec.cwseq.unwrap_or(0);
    let cw_word = (lbit << 3) | (rbit << 2) | mbit;
    let mut body = Vec::with_capacity(10 + usize::from(paylen) + payload_bytes.len());
    // Keep exact DEFAULT_BODY byte order when all defaults are active.
    if spec.ecid.is_none()
        && spec.reserved.is_none()
        && spec.lbit.is_none()
        && spec.rbit.is_none()
        && spec.mbit.is_none()
        && spec.frg.is_none()
        && spec.cwlen.is_none()
        && spec.cwseq.is_none()
        && spec.pattern.is_none()
        && spec.paylen.is_none()
    {
        body.clear();
        body.extend_from_slice(DEFAULT_BODY);
    } else {
        body.clear();
        body.extend_from_slice(&((ecid << 12) | u32::from(res)).to_be_bytes());
        body.push(cw_word);
        body.push((frg << 6) | cwlen);
        body.extend_from_slice(&cwseq.to_be_bytes());
        body.extend_from_slice(&paylen.to_be_bytes());
        let p_len = usize::from(paylen);
        for i in 0..p_len {
            body.push(pat.get(i % pat.len().max(1)).copied().unwrap_or(0xAA));
        }
    }
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x88D8,
        &body,
    ))
}
