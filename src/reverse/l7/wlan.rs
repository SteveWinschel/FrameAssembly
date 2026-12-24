//! IEEE 802.11 Wireless LAN (via TZSP) (`wlan`) reverse decompiler.
//!
//! Standard: IEEE 802.11-2020 (encapsulated in TZSP v1 encap 0x0012).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_le_u16};
use crate::reverse::{ProtocolDissection, mac_at, push_if, push_mac_if, push_str_if};

/// Default IEEE 802.11 receiver address (`ff:ff:ff:ff:ff:ff`).
const DEF_ADDR1: [u8; 6] = [0xFF; 6];

/// Default IEEE 802.11 transmitter address and BSSID (`02:00:00:00:00:01`).
const DEF_ADDR2: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

/// Attempts to dissect a `wlan` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_wlan(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 5
        || *payload.first()? != 0x01
        || *payload.get(1)? != 0x00
        || c_be_u16(payload, 2)? != 0x0012
    {
        return None;
    }
    let mut pos = 4usize;
    let mut found_end = false;
    for _ in 0..64 {
        let tag = *payload.get(pos)?;
        if tag == 0x00 {
            pos = pos.checked_add(1)?;
        } else if tag == 0x01 {
            pos = pos.checked_add(1)?;
            found_end = true;
            break;
        } else {
            let tlen = usize::from(*payload.get(pos.checked_add(1)?)?);
            pos = pos.checked_add(2)?.checked_add(tlen)?;
        }
    }
    if !found_end {
        return None;
    }
    let frame = payload.get(pos..)?;
    if frame.len() < 38 || *frame.get(36)? != 0x00 {
        return None;
    }
    let fc0 = *frame.first()?;
    let subtype = (fc0 >> 4) & 0x0F;
    let frametype = (fc0 >> 2) & 0x03;
    let duration = c_le_u16(frame, 2)?;
    let addr1 = mac_at(frame, 4);
    let addr2 = mac_at(frame, 10);
    let bssid = mac_at(frame, 16);
    let beaconint = c_le_u16(frame, 32)?;
    let capinfo = c_le_u16(frame, 34)?;
    let ssid_len = usize::from(*frame.get(37)?);
    if ssid_len > 32 {
        return None;
    }
    let ssid_end = 38usize.checked_add(ssid_len)?;
    let ssid = core::str::from_utf8(frame.get(38..ssid_end)?).ok()?;
    let mut tokens = String::from("wlan");
    push_if(&mut tokens, "subtype", subtype, 8);
    push_if(&mut tokens, "frametype", frametype, 0);
    push_if(&mut tokens, "duration", duration, 0);
    push_mac_if(&mut tokens, "addr1", addr1, DEF_ADDR1);
    push_mac_if(&mut tokens, "addr2", addr2, DEF_ADDR2);
    push_mac_if(&mut tokens, "bssid", bssid, DEF_ADDR2);
    push_if(&mut tokens, "beaconint", beaconint, 100);
    push_if(&mut tokens, "capinfo", capinfo, 1025);
    push_str_if(&mut tokens, "ssid", ssid, "test");
    Some(ProtocolDissection {
        protocol: Protocol::Wlan,
        tokens,
        residual_payload: frame.get(ssid_end..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
