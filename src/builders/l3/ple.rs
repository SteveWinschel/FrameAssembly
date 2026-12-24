//! Private Line Emulation / BIT-EMU (`ple`) Layer 3 wire payload builder.
//!
//! Standard: RFC 9801 (IANA 147 BIT-EMU).

use alloc::vec::Vec;

use crate::ast::PleSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ple` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x01, 0x80, 0x60, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x12, 0x34, 0x56, 0x78,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// Builds a `ple` wire payload from `spec` and `payload_bytes`.
pub fn build_ple_payload(_ctx: &WireContext<'_>, spec: &PleSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let pfn = spec.pfn.unwrap_or(0) & 0x0F;
    let lbit = spec.lbit.unwrap_or(false);
    let rbit = spec.rbit.unwrap_or(false);
    let rsv = spec.rsv.unwrap_or(0) & 0x03;
    let frg = spec.frg.unwrap_or(0) & 0x03;
    let cwlen = spec.cwlen.unwrap_or(0) & 0x3F;
    let cwseq = spec.cwseq.unwrap_or(1);
    let bitstream = spec.bitstream.as_deref().unwrap_or(&DEFAULT_BODY[16..]);
    let b0 = (pfn << 4) | (u8::from(lbit) << 3) | (u8::from(rbit) << 2) | rsv;
    let b1 = (frg << 6) | cwlen;
    let mut body = Vec::with_capacity(16 + bitstream.len() + payload_bytes.len());
    body.push(b0);
    body.push(b1);
    body.extend_from_slice(&cwseq.to_be_bytes());
    body.extend_from_slice(&DEFAULT_BODY[4..16]);
    body.extend_from_slice(bitstream);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
