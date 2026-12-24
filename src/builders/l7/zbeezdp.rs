//! ZigBee Device Profile (ZDP) (`zbeezdp`) Layer 7 wire payload builder.
//!
//! Standard: ZigBee PRO R22 §2.4.

use alloc::vec::Vec;

use crate::ast::ZbeezdpSpec;
use crate::builders::WireContext;
use crate::builders::carriers::{build_zep_v2_data, crc16_ieee802154};

/// Default ZigBee ZDP cluster-list payload matching the default wire body.
pub(crate) const DEF_ZDPDATA: &[u8] = &[0x01, 0x06, 0x00, 0x00];

/// Builds a `zbeezdp` wire payload from `spec` and `payload_bytes`.
pub fn build_zbeezdp_payload(
    _ctx: &WireContext<'_>,
    spec: &ZbeezdpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let panid = spec.panid.unwrap_or(0x1234);
    let clusterid = spec.clusterid.unwrap_or(6);
    let zdpseq = spec.zdpseq.unwrap_or(1);
    let nwkaddr = spec.nwkaddr.unwrap_or(0);
    let profileid = spec.profileid.unwrap_or(0x0104);
    let zdpdata = spec.zdpdata.as_deref().unwrap_or(DEF_ZDPDATA);
    let mut psdu = Vec::with_capacity(30 + zdpdata.len() + 2);
    psdu.extend_from_slice(&0x8841u16.to_le_bytes());
    psdu.push(0x01);
    psdu.extend_from_slice(&panid.to_le_bytes());
    psdu.extend_from_slice(&[0x00, 0x00, 0x01, 0x00]);
    psdu.extend_from_slice(&[0x08, 0x00, 0x00, 0x00, 0x34, 0x12, 0x0A, 0x01]);
    psdu.extend_from_slice(&[0x00, 0x00]); // APS FCF=0, dst ep=0 (ZDP)
    psdu.extend_from_slice(&clusterid.to_le_bytes());
    psdu.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]); // profile=0 (ZDP), src ep=0, cnt=1
    psdu.push(zdpseq);
    psdu.extend_from_slice(&nwkaddr.to_le_bytes());
    psdu.extend_from_slice(&profileid.to_le_bytes());
    psdu.extend_from_slice(zdpdata);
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
