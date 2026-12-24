//! RFC 1006 TPKT ISO-on-TCP Header (`tpkt`) Layer 7 wire payload builder.
//!
//! Standard: RFC 1006.

use alloc::vec::Vec;

use crate::ast::TpktSpec;
use crate::builders::WireContext;
use crate::builders::carriers::build_tpkt_cotp_dt;

/// Builds a `tpkt` wire payload from `spec` and `payload_bytes`.
///
/// Note: COTP CR and OSI Session/Presentation/ACSE modifiers do not exist on a bare TPKT/COTP DT header.
pub fn build_tpkt_payload(
    _ctx: &WireContext<'_>,
    spec: &TpktSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let apdu = spec.apduhex.as_deref().unwrap_or(&[]);
    let mut body = build_tpkt_cotp_dt(apdu);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
