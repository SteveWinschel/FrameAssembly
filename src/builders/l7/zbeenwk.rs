//! ZigBee Network Layer (NWK) over ZEPv2 (`zbeenwk`) Layer 7 wire payload builder.
//!
//! Standard: ZigBee PRO R22 §3.3.

use alloc::vec::Vec;

use crate::ast::ZbeenwkSpec;
use crate::builders::WireContext;
use crate::builders::carriers::{build_zep_v2_data, crc16_ieee802154};

/// Default ZigBee NWK payload bytes matching the default wire body.
pub(crate) const DEF_NWKDATA: &[u8] = &[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];

/// Builds a `zbeenwk` wire payload from `spec` and `payload_bytes`.
pub fn build_zbeenwk_payload(
    _ctx: &WireContext<'_>,
    spec: &ZbeenwkSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let channel = spec.channel.unwrap_or(11);
    let panid = spec.panid.unwrap_or(0x1234);
    let nwkfcf = spec.nwkfcf.unwrap_or(0x0008);
    let nwkdst = spec.nwkdst.unwrap_or(0);
    let nwksrc = spec.nwksrc.unwrap_or(0x1234);
    let radius = spec.radius.unwrap_or(10);
    let nwkseq = spec.nwkseq.unwrap_or(1);
    let nwkdata = spec.nwkdata.as_deref().unwrap_or(DEF_NWKDATA);
    let mut psdu = Vec::with_capacity(17 + nwkdata.len() + 2);
    psdu.extend_from_slice(&0x8841u16.to_le_bytes());
    psdu.push(0x01);
    psdu.extend_from_slice(&panid.to_le_bytes());
    psdu.extend_from_slice(&[0x00, 0x00, 0x01, 0x00]);
    psdu.extend_from_slice(&nwkfcf.to_le_bytes());
    psdu.extend_from_slice(&nwkdst.to_le_bytes());
    psdu.extend_from_slice(&nwksrc.to_le_bytes());
    psdu.push(radius);
    psdu.push(nwkseq);
    psdu.extend_from_slice(nwkdata);
    let fcs = crc16_ieee802154(&psdu);
    psdu.extend_from_slice(&fcs.to_le_bytes());
    let mut body = build_zep_v2_data(channel, 1, 1, &psdu);
    if let Some(lqi_byte) = body.get_mut(8) {
        *lqi_byte = 200;
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
