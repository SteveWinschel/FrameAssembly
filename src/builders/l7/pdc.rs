//! PDC (Private Data Channel / IEEE C37.118 Predecessor) (`pdc`) Layer 7 wire payload builder.
//!
//! Standard: BPA PDCstream Protocol (Wireshark packet-pdc.c).

use alloc::vec::Vec;

use crate::ast::PdcSpec;
use crate::builders::WireContext;

/// Default 3-byte PDC payload placeholder.
pub(crate) const DEFAULT_DATA: [u8; 3] = [0x06, 0x07, 0x08];

/// Builds a `pdc` wire payload from `spec` and `payload_bytes`.
pub fn build_pdc_payload(_ctx: &WireContext<'_>, spec: &PdcSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let data = spec.data.as_deref().unwrap_or(&DEFAULT_DATA);
    let mut body = Vec::with_capacity(5 + data.len() + payload_bytes.len());
    body.extend_from_slice(&spec.li.unwrap_or(0x0102).to_be_bytes());
    body.push(spec.mpducode.unwrap_or(0x03));
    body.push(spec.cdt.unwrap_or(0x04));
    body.push(spec.state.unwrap_or(0x05));
    body.extend_from_slice(data);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
