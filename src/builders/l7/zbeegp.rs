//! ZigBee Green Power (ZGP) (`zbeegp`) Layer 7 wire payload builder.
//!
//! Standard: ZigBee Green Power Spec 1.1.2.

use alloc::vec::Vec;

use crate::ast::ZbeegpSpec;
use crate::builders::WireContext;
use crate::builders::carriers::{build_zep_v2_data, crc16_ieee802154};

/// Builds a `zbeegp` wire payload from `spec` and `payload_bytes`.
pub fn build_zbeegp_payload(
    _ctx: &WireContext<'_>,
    spec: &ZbeegpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let gpfcf = spec.gpfcf.unwrap_or(0x0C);
    let srcid = spec.srcid.unwrap_or(0x1234_5678);
    let gpcmd = spec.gpcmd.unwrap_or(0x20);
    let gpdata = spec.gpdata.as_deref().unwrap_or(&[]);
    let mut psdu = Vec::with_capacity(13 + gpdata.len() + 2);
    psdu.extend_from_slice(&0x0801u16.to_le_bytes());
    psdu.push(0x01);
    psdu.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
    psdu.push(gpfcf);
    psdu.extend_from_slice(&srcid.to_le_bytes());
    psdu.push(gpcmd);
    psdu.extend_from_slice(gpdata);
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
