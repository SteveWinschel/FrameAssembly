//! ZigBee Beacon Frame (`zbeebeacon`) Layer 7 wire payload builder.
//!
//! Standard: ZigBee PRO R22 §3.6.7.

use alloc::vec::Vec;

use crate::ast::ZbeebeaconSpec;
use crate::builders::WireContext;
use crate::builders::carriers::{build_zep_v2_data, crc16_ieee802154};

/// Builds a `zbeebeacon` wire payload from `spec` and `payload_bytes`.
pub fn build_zbeebeacon_payload(
    _ctx: &WireContext<'_>,
    spec: &ZbeebeaconSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let panid = spec.panid.unwrap_or(0x1234);
    let srcshort = spec.srcshort.unwrap_or(0);
    let superframe = spec.superframe.unwrap_or(0xCFFF);
    let stackprof = spec.stackprof.unwrap_or(2) & 0x0F;
    let mut epid = [0u8; 8];
    if let Some(src) = spec.epid.as_deref() {
        let n = src.len().min(8);
        if let (Some(dst_s), Some(src_s)) = (epid.get_mut(..n), src.get(..n)) {
            dst_s.copy_from_slice(src_s);
        }
    }
    let mut psdu = Vec::with_capacity(28);
    psdu.extend_from_slice(&0x8000u16.to_le_bytes());
    psdu.push(0x01);
    psdu.extend_from_slice(&panid.to_le_bytes());
    psdu.extend_from_slice(&srcshort.to_le_bytes());
    psdu.extend_from_slice(&superframe.to_le_bytes());
    psdu.extend_from_slice(&[0x00, 0x00, 0x00]); // GTS, pending, protocol ID=0 (ZigBee)
    psdu.push(0x20 | stackprof); // nwk protocol version 2 | stack profile
    psdu.push(0x84); // router/end-device capacity
    psdu.extend_from_slice(&epid);
    psdu.extend_from_slice(&[0x00; 4]); // TX offset + update ID
    let fcs = crc16_ieee802154(&psdu);
    psdu.extend_from_slice(&fcs.to_le_bytes());
    let mut body = build_zep_v2_data(11, 1, 1, &psdu);
    if let Some(lqi_byte) = body.get_mut(8) {
        *lqi_byte = 200;
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
