//! ISO 8823 / X.226 OSI Presentation (`osipres`) Layer 7 wire payload builder.
//!
//! Standard: ISO/IEC 8823 / ITU-T X.226.

use alloc::vec::Vec;

use crate::ast::OsipresSpec;
use crate::builders::WireContext;
use crate::builders::carriers::{build_tpkt_cotp_dt, wrap_der_tlv};

/// Standard ISO 8327-1 Session CN parameter bytes matching the default wire body.
const SES_PARAMS: &[u8] = &[
    0x05, 0x06, 0x13, 0x01, 0x00, 0x16, 0x01, 0x02, 0x14, 0x02, 0x00, 0x02,
];

/// ISO 8823 Presentation mode-selector (normal mode) and selectors matching the default wire body.
const PRES_MODE: &[u8] = &[0xA0, 0x03, 0x80, 0x01, 0x01];

/// ISO 8823 calling and called presentation selectors matching the default wire body.
const PRES_SELS: &[u8] = &[
    0x81, 0x04, 0x00, 0x00, 0x00, 0x01, 0x82, 0x04, 0x00, 0x00, 0x00, 0x01,
];

/// Appends an ISO 8327-1 Session LI length field (extended `0xFF u16` for `>= 255`).
fn push_ses_len(out: &mut Vec<u8>, len: usize) {
    if len < 0xFF {
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        out.push(0xFF);
        out.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes());
    }
}

/// Builds a `osipres` wire payload from `spec` and `payload_bytes`.
///
/// Note: COTP CR and ACSE modifiers do not exist on a Presentation-only COTP DT frame.
pub fn build_osipres_payload(
    _ctx: &WireContext<'_>,
    spec: &OsipresSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let spdu = spec.spdu.unwrap_or(13);
    let apdu = spec.apduhex.as_deref().unwrap_or(&[]);
    let mut a2_inner = Vec::with_capacity(PRES_SELS.len() + apdu.len());
    a2_inner.extend_from_slice(PRES_SELS);
    a2_inner.extend_from_slice(apdu);
    let a2 = wrap_der_tlv(0xA2, &a2_inner);
    let mut cp_inner = Vec::with_capacity(PRES_MODE.len() + a2.len());
    cp_inner.extend_from_slice(PRES_MODE);
    cp_inner.extend_from_slice(&a2);
    let pres = wrap_der_tlv(0x31, &cp_inner);
    let mut ses_params = Vec::with_capacity(SES_PARAMS.len() + 4 + pres.len());
    ses_params.extend_from_slice(SES_PARAMS);
    ses_params.push(0xC1);
    push_ses_len(&mut ses_params, pres.len());
    ses_params.extend_from_slice(&pres);
    let mut ses = Vec::with_capacity(4 + ses_params.len());
    ses.push(spdu);
    push_ses_len(&mut ses, ses_params.len());
    ses.extend_from_slice(&ses_params);
    let mut body = build_tpkt_cotp_dt(&ses);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
