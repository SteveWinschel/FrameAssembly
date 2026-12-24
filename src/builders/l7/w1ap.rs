//! 3GPP W1AP (NG-RAN ng-eNB CU-DU) (`w1ap`) Layer 7 wire payload builder.
//!
//! Standard: 3GPP TS 37.473 (<https://www.3gpp.org/ftp/Specs/archive/37_series/37.473/>).

use alloc::vec::Vec;

use crate::ast::W1apSpec;
use crate::builders::WireContext;

/// Default zero-modifier `w1ap` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00];

/// Default APER-encoded ProtocolIEs payload (3 zero bytes in `DEFAULT_BODY`).
const DEFAULT_IES: &[u8] = &[0x00, 0x00, 0x00];

/// Appends an ITU-T X.691 APER open-type length determinant (`< 16384`).
fn push_aper_len(buf: &mut Vec<u8>, len: usize) {
    if len < 128 {
        buf.push(len as u8);
    } else {
        let val = 0x8000u16 | ((u16::try_from(len).unwrap_or(0x3FFF)) & 0x3FFF);
        buf.extend_from_slice(&val.to_be_bytes());
    }
}

/// Builds a `w1ap` wire payload from `spec` and `payload_bytes`.
pub fn build_w1ap_payload(
    _ctx: &WireContext<'_>,
    spec: &W1apSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == W1apSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let pdu_byte = match spec.pdukind.unwrap_or(0) {
        0 => 0x00,
        1 => 0x20,
        _ => 0x40,
    };
    let proccode = spec.proccode.unwrap_or(0) & 0x3F;
    let crit_byte = match spec.criticality.unwrap_or(0) {
        0 => 0x00,
        1 => 0x40,
        _ => 0x80,
    };
    let ies = spec.ies.as_deref().unwrap_or(DEFAULT_IES);

    let mut out = Vec::with_capacity(5 + ies.len() + payload_bytes.len());
    out.push(pdu_byte);
    out.push(proccode);
    out.push(crit_byte);
    push_aper_len(&mut out, ies.len());
    out.extend_from_slice(ies);
    out.extend_from_slice(payload_bytes);
    out
}
