//! OBEX (Object Exchange) over TCP/IP (`obex`) Layer 7 wire payload builder.
//!
//! Standard: IrDA / Bluetooth SIG OBEX 1.5 (TCP/UDP 650).

use alloc::vec::Vec;

use crate::ast::ObexSpec;
use crate::builders::WireContext;

/// Default zero-modifier `obex` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x80, 0x00, 0x07, 0x10, 0x00, 0x04, 0x00];

/// Builds a `obex` wire payload from `spec` and `payload_bytes`.
pub fn build_obex_payload(
    _ctx: &WireContext<'_>,
    spec: &ObexSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let _ = spec;
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
