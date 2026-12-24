//! ZigBee Application Support Layer (APS) (`zbeeaps`) Layer 7 wire payload builder.
//!
//! Standard: ZigBee PRO R22 §2.2.5.

use alloc::vec::Vec;

use crate::ast::ZbeeapsSpec;
use crate::builders::WireContext;
use crate::builders::carriers::{build_zep_v2_data, crc16_ieee802154};

/// Builds a `zbeeaps` wire payload from `spec` and `payload_bytes`.
pub fn build_zbeeaps_payload(
    _ctx: &WireContext<'_>,
    spec: &ZbeeapsSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let panid = spec.panid.unwrap_or(0x1234);
    let nwkdst = spec.nwkdst.unwrap_or(0);
    let nwksrc = spec.nwksrc.unwrap_or(0x1234);
    let apsfcf = spec.apsfcf.unwrap_or(0);
    let dstep = spec.dstep.unwrap_or(1);
    let clusterid = spec.clusterid.unwrap_or(0);
    let profileid = spec.profileid.unwrap_or(0x0104);
    let srcep = spec.srcep.unwrap_or(1);
    let apscnt = spec.apscnt.unwrap_or(1);
    let mut psdu = Vec::with_capacity(27);
    psdu.extend_from_slice(&0x8841u16.to_le_bytes());
    psdu.push(0x01);
    psdu.extend_from_slice(&panid.to_le_bytes());
    psdu.extend_from_slice(&[0x00, 0x00, 0x01, 0x00]);
    psdu.extend_from_slice(&0x0008u16.to_le_bytes());
    psdu.extend_from_slice(&nwkdst.to_le_bytes());
    psdu.extend_from_slice(&nwksrc.to_le_bytes());
    psdu.extend_from_slice(&[0x0A, 0x01]);
    psdu.push(apsfcf);
    psdu.push(dstep);
    psdu.extend_from_slice(&clusterid.to_le_bytes());
    psdu.extend_from_slice(&profileid.to_le_bytes());
    psdu.push(srcep);
    psdu.push(apscnt);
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
