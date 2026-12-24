//! ISO 8327-1 / X.225 OSI Session (`osises`) Layer 7 wire payload builder.
//!
//! Standard: ISO/IEC 8327-1 / ITU-T X.225.

use alloc::vec::Vec;

use crate::ast::OsisesSpec;
use crate::builders::WireContext;
use crate::builders::carriers::build_tpkt_cotp_dt;

/// Standard ISO 8327-1 Session CN parameter bytes matching the default wire body.
const SES_PARAMS: &[u8] = &[
    0x05, 0x06, 0x13, 0x01, 0x00, 0x16, 0x01, 0x02, 0x14, 0x02, 0x00, 0x02,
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

/// Builds a `osises` wire payload from `spec` and `payload_bytes`.
///
/// Note: COTP CR and Presentation/ACSE modifiers do not exist on a Session-only COTP DT frame.
pub fn build_osises_payload(
    _ctx: &WireContext<'_>,
    spec: &OsisesSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let spdu = spec.spdu.unwrap_or(13);
    let apdu = spec.apduhex.as_deref().unwrap_or(&[]);
    let mut ses = Vec::with_capacity(4 + SES_PARAMS.len() + apdu.len());
    ses.push(spdu);
    push_ses_len(&mut ses, SES_PARAMS.len().saturating_add(apdu.len()));
    ses.extend_from_slice(SES_PARAMS);
    ses.extend_from_slice(apdu);
    let mut body = build_tpkt_cotp_dt(&ses);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
