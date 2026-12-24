//! Alcatel-Lucent Universal Alcatel over UDP (`uaudp`) Layer 7 wire payload builder.
//!
//! Standard: Alcatel-Lucent UA/UDP (UDP 32000/32512, Wireshark packet-uaudp.c).

use alloc::vec::Vec;

use crate::ast::UaudpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `uaudp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x00, 0x00];

/// Builds a `uaudp` wire payload from `spec` and `payload_bytes`.
pub fn build_uaudp_payload(
    _ctx: &WireContext<'_>,
    spec: &UaudpSpec,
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
