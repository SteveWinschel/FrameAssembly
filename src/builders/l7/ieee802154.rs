//! IEEE 802.15.4 MAC over ZEPv2 (`ieee802154`) Layer 7 wire payload builder.
//!
//! Standard: IEEE 802.15.4-2020.

use alloc::vec::Vec;

use crate::ast::Ieee802154Spec;
use crate::builders::WireContext;
use crate::builders::carriers::{build_zep_v2_data, crc16_ieee802154};

/// Default IEEE 802.15.4 MAC payload bytes matching the default wire body.
pub(crate) const DEF_MACDATA: &[u8] = &[0xAA, 0xBB];

/// Builds a `ieee802154` wire payload from `spec` and `payload_bytes`.
pub fn build_ieee802154_payload(
    _ctx: &WireContext<'_>,
    spec: &Ieee802154Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let channel = spec.channel.unwrap_or(11);
    let lqi = spec.lqi.unwrap_or(200);
    let fcf = spec.fcf.unwrap_or(0x8841);
    let macseq = spec.macseq.unwrap_or(1);
    let panid = spec.panid.unwrap_or(0x1234);
    let dstshort = spec.dstshort.unwrap_or(0);
    let srcshort = spec.srcshort.unwrap_or(1);
    let macdata = spec.macdata.as_deref().unwrap_or(DEF_MACDATA);
    let mut psdu = Vec::with_capacity(9 + macdata.len() + 2);
    psdu.extend_from_slice(&fcf.to_le_bytes());
    psdu.push(macseq);
    psdu.extend_from_slice(&panid.to_le_bytes());
    psdu.extend_from_slice(&dstshort.to_le_bytes());
    psdu.extend_from_slice(&srcshort.to_le_bytes());
    psdu.extend_from_slice(macdata);
    let fcs = crc16_ieee802154(&psdu);
    psdu.extend_from_slice(&fcs.to_le_bytes());
    let mut body = build_zep_v2_data(channel, 1, 1, &psdu);
    if let Some(lqi_byte) = body.get_mut(8) {
        *lqi_byte = lqi;
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
