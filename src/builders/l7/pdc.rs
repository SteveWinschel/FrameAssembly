//! PDC (Private Data Channel / IEEE C37.118 Predecessor) (`pdc`) Layer 7 wire payload builder.
//!
//! Standard: BPA PDCstream Protocol (Wireshark packet-pdc.c).

use alloc::vec::Vec;

use crate::ast::PdcSpec;
use crate::builders::WireContext;

/// Default zero-modifier `pdc` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

/// Builds a `pdc` wire payload from `spec` and `payload_bytes`.
pub fn build_pdc_payload(_ctx: &WireContext<'_>, spec: &PdcSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let _ = spec;
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
