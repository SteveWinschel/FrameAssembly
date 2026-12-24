//! IEN 116 Host Name Server (`nameserver`) Layer 7 wire payload builder.
//!
//! Standard: IEN 116 (<https://www.rfc-editor.org/ien/ien116.txt>).

use alloc::vec::Vec;

use crate::ast::NameserverSpec;
use crate::builders::WireContext;

/// Default zero-modifier `nameserver` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x0C, 0x21, 0x68, 0x6F, 0x73, 0x74, 0x2E, 0x6C, 0x6F, 0x63, 0x61, 0x6C, 0x0A,
];

/// Builds a `nameserver` wire payload from `spec` and `payload_bytes`.
pub fn build_nameserver_payload(
    _ctx: &WireContext<'_>,
    spec: &NameserverSpec<'_>,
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
