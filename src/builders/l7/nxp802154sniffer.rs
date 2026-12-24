//! NXP 802.15.4 Sniffer Protocol (`nxp802154sniffer`) Layer 7 wire payload builder.
//!
//! Standard: NXP JN51xx/KW41Z IEEE 802.15.4 Sniffer UDP Format (UDP 49999).

use alloc::vec::Vec;

use crate::ast::Nxp802154snifferSpec;
use crate::builders::WireContext;

/// Default zero-modifier `nxp802154sniffer` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x01, 0x53, 0x4E, 0x46, 0x00, 0x0B, 0x64, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `nxp802154sniffer` wire payload from `spec` and `payload_bytes`.
pub fn build_nxp802154sniffer_payload(
    _ctx: &WireContext<'_>,
    spec: &Nxp802154snifferSpec<'_>,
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
