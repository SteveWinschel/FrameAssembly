//! NXP 802.15.4 Sniffer Protocol (`nxp802154sniffer`) Layer 7 wire payload builder.
//!
//! Standard: NXP JN51xx/KW41Z IEEE 802.15.4 Sniffer UDP Format (UDP 49999).

use alloc::vec::Vec;

use crate::ast::Nxp802154snifferSpec;
use crate::builders::WireContext;

/// Default 5-byte IEEE 802.15.4 frame placeholder.
pub(crate) const DEFAULT_WPAN: [u8; 5] = [0x00; 5];

/// Builds a `nxp802154sniffer` wire payload from `spec` and `payload_bytes`.
pub fn build_nxp802154sniffer_payload(
    _ctx: &WireContext<'_>,
    spec: &Nxp802154snifferSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let snifferid = spec.snifferid.unwrap_or("SNF").as_bytes();
    let id_len = snifferid.len().min(32);
    let wpan = spec.wpanbytes.as_deref().unwrap_or(&DEFAULT_WPAN);
    let wpan_len = wpan.len().min(127);
    let mut body = Vec::with_capacity(8 + id_len + wpan_len + payload_bytes.len());
    body.extend_from_slice(&spec.timestamp.unwrap_or(1).to_be_bytes());
    body.extend_from_slice(&snifferid[..id_len]);
    body.push(0x00);
    body.push(spec.channel.unwrap_or(11));
    body.push(spec.lqi.unwrap_or(100));
    body.push(wpan_len as u8);
    body.extend_from_slice(&wpan[..wpan_len]);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
