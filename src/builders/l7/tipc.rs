//! Transparent Inter Process Communication (TIPC) (`tipc`) wire payload builder.
//!
//! Standard: Linux TIPC v2 Protocol Specification (UDP 6118 & EtherType 0x88CA).

use alloc::vec::Vec;

use crate::ast::TipcSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tipc` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x40, 0xc0, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x10, 0x01,
];

/// Builds a `tipc` wire payload from `spec` and `payload_bytes`.
pub fn build_tipc_payload(
    _ctx: &WireContext<'_>,
    spec: &TipcSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == TipcSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let tipcver = spec.tipcver.unwrap_or(2) & 0x07;
    let user = spec.user.unwrap_or(0) & 0x0F;
    let hdrsize = spec.hdrsize.unwrap_or(6).clamp(6, 15);
    let nonseq = u32::from(spec.nonseq.unwrap_or(false));
    let hdr_bytes = usize::from(hdrsize) * 4;
    let bodyhex = spec.bodyhex.as_deref().unwrap_or(&[]);
    let total_len = hdr_bytes + bodyhex.len();
    let msgsz = spec.msgsz.unwrap_or(total_len as u32) & 0x0001_FFFF;

    let word0 = (u32::from(tipcver) << 29)
        | (u32::from(user) << 25)
        | (u32::from(hdrsize) << 21)
        | (nonseq << 20)
        | msgsz;

    let mut out = alloc::vec![0u8; hdr_bytes];
    out[0..4].copy_from_slice(&word0.to_be_bytes());
    out[6..8].copy_from_slice(&spec.ackseq.unwrap_or(0).to_be_bytes());
    out[10..12].copy_from_slice(&spec.linkseq.unwrap_or(0).to_be_bytes());
    out[12..16].copy_from_slice(&spec.prevnode.unwrap_or(0).to_be_bytes());
    out[16..20].copy_from_slice(&spec.origport.unwrap_or(0).to_be_bytes());
    out[20..24].copy_from_slice(&spec.destport.unwrap_or(16_781_313).to_be_bytes());
    out.extend_from_slice(bodyhex);
    out.extend_from_slice(payload_bytes);
    out
}
