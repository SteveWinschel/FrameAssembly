//! Osmocom GSMTAP Log (`gsmtaplog`) Layer 7 wire payload builder.
//!
//! Standard: libosmocore GSMTAP_TYPE_OSMOCORE_LOG.

use alloc::vec::Vec;

use crate::ast::GsmtaplogSpec;
use crate::builders::WireContext;
use crate::builders::carriers::build_gsmtap_v2;

/// GSMTAP v2 interface type for `gsmtaplog`.
const GSM_TYPE: u8 = 16;

/// Default GSMTAP v2 sub-type matching [`DEFAULT_BODY`].
const DEF_SUB_TYPE: u8 = 0;

/// Default zero-modifier `gsmtaplog` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x02, 0x04, 0x10, 0x00, 0x00, 0x01, 0xBA, 0x14, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x00,
    0x65, 0x53, 0xF1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x6F, 0x73, 0x6D, 0x6F, 0x62, 0x74, 0x73, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xD2, 0x05, 0x00, 0x00, 0x00,
    0x52, 0x53, 0x4C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x72, 0x73, 0x6C, 0x2E, 0x63, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x2A, 0x6F, 0x6B, 0x0A, 0x00,
];

/// Builds a `gsmtaplog` wire payload from `spec` and `payload_bytes`.
pub fn build_gsmtaplog_payload(
    _ctx: &WireContext<'_>,
    spec: &GsmtaplogSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let timeslot = spec.timeslot.unwrap_or(0);
    let arfcn = spec.arfcn.unwrap_or(1);
    let subtype = spec.subtype.unwrap_or(DEF_SUB_TYPE);
    let framenum = spec.framenum.unwrap_or(100);
    let inner = spec
        .rawhex
        .as_deref()
        .filter(|b| !b.is_empty())
        .unwrap_or(DEFAULT_BODY.get(16..).unwrap_or(&[]));
    let mut body = build_gsmtap_v2(GSM_TYPE, subtype, arfcn, inner);
    if let Some(ts) = body.get_mut(3) {
        *ts = timeslot;
    }
    if let Some(sig) = body.get_mut(6) {
        *sig = 0xBA;
    }
    if let Some(snr) = body.get_mut(7) {
        *snr = 0x14;
    }
    if let Some(fn_slot) = body.get_mut(8..12) {
        fn_slot.copy_from_slice(&framenum.to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
