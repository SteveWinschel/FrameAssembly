//! MPEG-2 Transport Stream (ISO/IEC 13818-1) (`mp2t`) wire payload builder.
//!
//! Standard: ISO/IEC 13818-1 (TCP/UDP `12340`, 188-byte TS packet).

use crate::ast::Mp2tSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds an `mp2t` wire payload from `spec` and `payload_bytes`.
pub fn build_mp2t_payload(
    _ctx: &WireContext<'_>,
    spec: &Mp2tSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let sync = spec.syncbyte.unwrap_or(0x47);
    let tei = u8::from(spec.tei.unwrap_or(false));
    let pusi = u8::from(spec.pusi.unwrap_or(false));
    let prio = u8::from(spec.prio.unwrap_or(false));
    let pid = spec.pid.unwrap_or(0x1FFF) & 0x1FFF;
    let tsc = spec.scrambling.unwrap_or(0) & 0x03;
    let afc = spec.afc.unwrap_or(1) & 0x03;
    let cc = spec.cc.unwrap_or(0) & 0x0F;
    let fill = spec.fillbyte.unwrap_or(0xFF);
    let data = spec.data.as_deref().unwrap_or(&[]);

    let mut out = alloc::vec![fill; 188];
    out[0] = sync;
    out[1] = (tei << 7) | (pusi << 6) | (prio << 5) | ((pid >> 8) as u8);
    out[2] = (pid & 0xFF) as u8;
    out[3] = (tsc << 6) | (afc << 4) | cc;
    let take = data.len().min(184);
    out[4..4 + take].copy_from_slice(&data[..take]);
    out.extend_from_slice(payload_bytes);
    out
}
