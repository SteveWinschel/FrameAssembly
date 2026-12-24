//! Mesh Link Establishment (Thread / OpenThread) (`mle`) Layer 7 wire payload builder.
//!
//! Standard: Thread Specification / draft-kelsey-intarea-mesh-link-establishment (UDP 19788 over 6LoWPAN/ZEP).

use alloc::vec::Vec;

use crate::ast::MleSpec;
use crate::builders::WireContext;
use crate::builders::carriers::{build_zep_v2_data, crc16_ieee802154, internet_checksum};

/// Default zero-modifier `mle` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x45, 0x58, 0x02, 0x01, 0x0B, 0x00, 0x01, 0x01, 0xC8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x42,
    0x41, 0x88, 0x01, 0x34, 0x12, 0x00, 0x00, 0x01, 0x00, 0x41, 0x60, 0x00, 0x00, 0x00, 0x00, 0x0E,
    0x11, 0x40, 0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0xFF, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x4D, 0x4C, 0x4D, 0x4C, 0x00, 0x0E, 0x68, 0xB3, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xFC, 0x0E,
];

/// Builds a `mle` wire payload from `spec` and `payload_bytes`.
pub fn build_mle_payload(_ctx: &WireContext<'_>, spec: &MleSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let sechdr = spec.sechdr.unwrap_or(0xFF);
    let cmd = spec.cmd.unwrap_or(0);
    let mut psdu = DEFAULT_BODY
        .get(32..DEFAULT_BODY.len().saturating_sub(2))
        .unwrap_or(&[])
        .to_vec();
    if let Some(s) = psdu.get_mut(58) {
        *s = sechdr;
    }
    if let Some(c) = psdu.get_mut(59) {
        *c = cmd;
    }
    if let Some(csum_slot) = psdu.get_mut(56..58) {
        csum_slot.copy_from_slice(&[0x00, 0x00]);
    }
    if let (Some(src), Some(dst), Some(udp)) =
        (psdu.get(18..34), psdu.get(34..50), psdu.get(50..64))
    {
        let mut pseudo = Vec::with_capacity(40 + udp.len());
        pseudo.extend_from_slice(src);
        pseudo.extend_from_slice(dst);
        pseudo.extend_from_slice(&u32::try_from(udp.len()).unwrap_or(0).to_be_bytes());
        pseudo.extend_from_slice(&[0x00, 0x00, 0x00, 17]);
        pseudo.extend_from_slice(udp);
        let csum = internet_checksum(&pseudo);
        if let Some(csum_slot) = psdu.get_mut(56..58) {
            csum_slot.copy_from_slice(&csum.to_be_bytes());
        }
    }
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
