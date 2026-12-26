//! DTN Asynchronous Management Protocol (`amp`) Layer 7 wire payload builder.
//!
//! Standard: CCSDS/IETF DTN Asynchronous Management Protocol (UDP 4557).

use alloc::vec::Vec;

use crate::ast::AmpSpec;
use crate::builders::WireContext;

/// Builds an `amp` wire payload from `spec` and `payload_bytes`.
pub fn build_amp_payload(_ctx: &WireContext<'_>, spec: &AmpSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let cbor = spec.cborbody.as_deref().unwrap_or(&[]);
    let mut body = Vec::with_capacity(2 + cbor.len() + payload_bytes.len());
    body.push(spec.msgheader.unwrap_or(1));
    body.push(spec.msgtype.unwrap_or(0));
    body.extend_from_slice(cbor);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
