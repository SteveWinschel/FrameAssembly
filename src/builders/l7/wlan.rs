//! IEEE 802.11 Wireless LAN (via TZSP) (`wlan`) Layer 7 wire payload builder.
//!
//! Standard: IEEE 802.11-2020 (encapsulated in TZSP v1 encap 0x0012).

use alloc::vec::Vec;

use crate::ast::WlanSpec;
use crate::builders::WireContext;

/// Default IEEE 802.11 receiver address (`ff:ff:ff:ff:ff:ff`).
const DEF_ADDR1: [u8; 6] = [0xFF; 6];

/// Default IEEE 802.11 transmitter address and BSSID (`02:00:00:00:00:01`).
const DEF_ADDR2: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

/// Builds a `wlan` wire payload from `spec` and `payload_bytes`.
pub fn build_wlan_payload(
    _ctx: &WireContext<'_>,
    spec: &WlanSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let subtype = spec.subtype.unwrap_or(8) & 0x0F;
    let frametype = spec.frametype.unwrap_or(0) & 0x03;
    let duration = spec.duration.unwrap_or(0);
    let addr1 = spec.addr1.unwrap_or(DEF_ADDR1);
    let addr2 = spec.addr2.unwrap_or(DEF_ADDR2);
    let bssid = spec.bssid.unwrap_or(DEF_ADDR2);
    let beaconint = spec.beaconint.unwrap_or(100);
    let capinfo = spec.capinfo.unwrap_or(1025);
    let ssid_raw = spec.ssid.unwrap_or("test").as_bytes();
    let ssid = ssid_raw.get(..ssid_raw.len().min(32)).unwrap_or(ssid_raw);

    let fc0 = (subtype << 4) | (frametype << 2);
    let mut body = Vec::with_capacity(43 + ssid.len() + payload_bytes.len());
    // TZSP v1 header: version=1, type=0 (RX), encap=0x0012 (IEEE 802.11), TAG_END=0x01.
    body.extend_from_slice(&[0x01, 0x00, 0x00, 0x12, 0x01]);
    // IEEE 802.11 Management Beacon header (24 bytes).
    body.extend_from_slice(&[fc0, 0x00]);
    body.extend_from_slice(&duration.to_le_bytes());
    body.extend_from_slice(&addr1);
    body.extend_from_slice(&addr2);
    body.extend_from_slice(&bssid);
    body.extend_from_slice(&[0x00, 0x00]); // sequence control
    // Beacon fixed fields: timestamp (8B), beacon interval (2B LE), capability info (2B LE).
    body.extend_from_slice(&[0u8; 8]);
    body.extend_from_slice(&beaconint.to_le_bytes());
    body.extend_from_slice(&capinfo.to_le_bytes());
    // SSID Information Element (element ID 0, length, value).
    body.push(0x00);
    body.push(u8::try_from(ssid.len()).unwrap_or(32));
    body.extend_from_slice(ssid);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
