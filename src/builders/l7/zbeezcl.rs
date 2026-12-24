//! ZigBee Cluster Library (ZCL) (`zbeezcl`) Layer 7 wire payload builder.
//!
//! Standard: ZigBee ZCL Specification Rev 8.

use alloc::vec::Vec;

use crate::ast::ZbeezclSpec;
use crate::builders::WireContext;
use crate::builders::carriers::{build_zep_v2_data, crc16_ieee802154};

/// Builds a `zbeezcl` wire payload from `spec` and `payload_bytes`.
pub fn build_zbeezcl_payload(
    _ctx: &WireContext<'_>,
    spec: &ZbeezclSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let panid = spec.panid.unwrap_or(0x1234);
    let clusterid = spec.clusterid.unwrap_or(6);
    let profileid = spec.profileid.unwrap_or(0x0104);
    let zclfc = spec.zclfc.unwrap_or(0);
    let zclseq = spec.zclseq.unwrap_or(1);
    let zclcmd = spec.zclcmd.unwrap_or(0);
    let attrid = spec.attrid.unwrap_or(0);
    let zcldata = spec.zcldata.as_deref().unwrap_or(&[]);
    let mut psdu = Vec::with_capacity(30 + zcldata.len() + 2);
    psdu.extend_from_slice(&0x8841u16.to_le_bytes());
    psdu.push(0x01);
    psdu.extend_from_slice(&panid.to_le_bytes());
    psdu.extend_from_slice(&[0x00, 0x00, 0x01, 0x00]);
    psdu.extend_from_slice(&[0x08, 0x00, 0x00, 0x00, 0x34, 0x12, 0x0A, 0x01]);
    psdu.extend_from_slice(&[0x00, 0x01]); // APS FCF=0, dst ep=1
    psdu.extend_from_slice(&clusterid.to_le_bytes());
    psdu.extend_from_slice(&profileid.to_le_bytes());
    psdu.extend_from_slice(&[0x01, 0x01]); // src ep=1, APS counter=1
    psdu.push(zclfc);
    psdu.push(zclseq);
    psdu.push(zclcmd);
    psdu.extend_from_slice(&attrid.to_le_bytes());
    psdu.extend_from_slice(zcldata);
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
