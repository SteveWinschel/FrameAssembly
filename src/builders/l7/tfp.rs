//! Tinkerforge Protocol (TFP) (`tfp`) wire payload builder.
//!
//! Standard: Tinkerforge Brick/Bricklet TCP/IP Protocol (TCP 4223).

use alloc::vec::Vec;

use crate::ast::TfpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tfp` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x00, 0x00, 0x00, 0x08, 0xfe, 0x18, 0x00];

/// Builds a `tfp` wire payload from `spec` and `payload_bytes`.
pub fn build_tfp_payload(_ctx: &WireContext<'_>, spec: &TfpSpec, payload_bytes: &[u8]) -> Vec<u8> {
    if *spec == TfpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let body = spec.bodyhex.as_deref().unwrap_or(&[]);
    let total_len = spec.tfplen.unwrap_or((8 + body.len()).min(255) as u8);
    let seq = spec.tfpseq.unwrap_or(1) & 0x0f;
    let r_bit = 1u8;
    let a_bit = u8::from(spec.authbit);
    let oo = spec.oooptions.unwrap_or(0) & 0x03;
    let byte6 = (seq << 4) | (r_bit << 3) | (a_bit << 2) | oo;
    let byte7 = ((spec.errcode.unwrap_or(0) & 0x03) << 6) | (spec.futureuse.unwrap_or(0) & 0x3f);

    let mut out = Vec::with_capacity(8 + body.len() + payload_bytes.len());
    out.extend_from_slice(&spec.tfpuid.unwrap_or(0).to_le_bytes());
    out.push(total_len);
    out.push(spec.fid.unwrap_or(254));
    out.push(byte6);
    out.push(byte7);
    out.extend_from_slice(body);
    out.extend_from_slice(payload_bytes);
    out
}
