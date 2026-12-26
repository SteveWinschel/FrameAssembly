//! Cisco Wireless IDS Capture Protocol (`cwids`) Layer 7 wire payload builder.
//!
//! Standard: Cisco WLC Wireless IDS Frame Capture (UDP).

use alloc::vec::Vec;

use crate::ast::CwidsSpec;
use crate::builders::WireContext;

/// Default 10-byte IEEE 802.11 ACK frame payload.
pub(crate) const DEFAULT_WLANFRAME: &[u8] =
    &[0xD4, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

/// Builds a `cwids` wire payload from `spec` and `payload_bytes`.
pub fn build_cwids_payload(
    _ctx: &WireContext<'_>,
    spec: &CwidsSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let wlan = spec.wlanframe.as_deref().unwrap_or(DEFAULT_WLANFRAME);
    let def_len = if spec.wlanframe.is_some() {
        u16::try_from(wlan.len()).unwrap_or(u16::MAX)
    } else {
        0
    };
    let origlen = spec.origlen.unwrap_or(def_len);
    let caplen = spec.caplen.unwrap_or(def_len);
    let ts_be = spec.timestamp.unwrap_or(0).to_be_bytes();

    let mut out = Vec::with_capacity(28 + wlan.len() + payload_bytes.len());
    out.extend_from_slice(&spec.version.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&ts_be[2..8]);
    out.extend_from_slice(&[0x00; 11]);
    out.push(spec.channel.unwrap_or(10));
    out.extend_from_slice(&origlen.to_be_bytes());
    out.extend_from_slice(&caplen.to_be_bytes());
    out.extend_from_slice(&[0x00; 4]);
    out.extend_from_slice(wlan);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
