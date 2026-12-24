//! DL/T 645-2007 Smart Electricity Meter (`dlt645`) Layer 7 wire payload builder.
//!
//! Standard: DL/T 645-2007 (Chinese National Standard, Multi-function Energy Meter Comm Protocol).

use alloc::vec::Vec;

use crate::ast::Dlt645Spec;
use crate::builders::WireContext;

/// Default 6-byte BCD meter address.
pub(crate) const DEFAULT_ADDR: &[u8] = &[0x01, 0x00, 0x00, 0x00, 0x00, 0x00];

/// Computes the DL/T 645 modulo-256 additive frame checksum.
pub(crate) fn dlt645_checksum(data: &[u8]) -> u8 {
    data.iter().fold(0u8, |acc, &b| acc.wrapping_add(b))
}

/// Builds a `dlt645` wire payload from `spec` and `payload_bytes`.
pub fn build_dlt645_payload(
    _ctx: &WireContext<'_>,
    spec: &Dlt645Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let preamble = usize::from(spec.fepreamble.unwrap_or(4));
    let mut addr = [0x01, 0x00, 0x00, 0x00, 0x00, 0x00];
    if let Some(a) = spec.meteraddr.as_deref()
        && a.len() == 6
    {
        addr.copy_from_slice(a);
    }
    let ctrl = spec.ctrl.unwrap_or(0x11);
    let dataid = spec.dataid.unwrap_or(0).to_le_bytes();
    let extra = spec.data.as_deref().unwrap_or(&[]);
    let len = u8::try_from(4usize.saturating_add(extra.len())).unwrap_or(204);

    let mut frame = Vec::with_capacity(12 + usize::from(len));
    frame.push(0x68);
    frame.extend_from_slice(&addr);
    frame.push(0x68);
    frame.push(ctrl);
    frame.push(len);
    for &b in &dataid {
        frame.push(b.wrapping_add(0x33));
    }
    for &b in extra.iter().take(usize::from(len.saturating_sub(4))) {
        frame.push(b.wrapping_add(0x33));
    }
    let cs = spec.checksum.unwrap_or_else(|| dlt645_checksum(&frame));
    frame.push(cs);
    frame.push(0x16);

    let mut out = Vec::with_capacity(preamble + frame.len() + payload_bytes.len());
    out.resize(preamble, 0xFE);
    out.extend_from_slice(&frame);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
