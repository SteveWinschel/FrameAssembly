//! Generic Access Network (GAN/UMA) (`uma`) wire payload builder.
//!
//! Standard: 3GPP TS 44.318.

use crate::ast::UmaSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `uma` wire payload from `spec` and `payload_bytes`.
pub fn build_uma_payload(_ctx: &WireContext<'_>, spec: &UmaSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let pd = spec.pd.unwrap_or(1) & 0x0F;
    let skip = spec.skip.unwrap_or(0) & 0x0F;
    let mut msgtype = 0x11u8;
    if spec.discovreq {
        msgtype = 0x01;
    }
    if spec.discovacc {
        msgtype = 0x02;
    }
    if spec.regrequest {
        msgtype = 0x10;
    }
    if spec.regaccept {
        msgtype = 0x11;
    }
    if spec.regreject {
        msgtype = 0x12;
    }
    if spec.deregister {
        msgtype = 0x14;
    }
    if spec.keepalive {
        msgtype = 0x74;
    }
    if let Some(m) = spec.msgtype {
        msgtype = m;
    }

    let mut body = Vec::with_capacity(4 + payload_bytes.len());
    body.extend_from_slice(&[0, 0, (skip << 4) | pd, msgtype]);
    if let Some(ref ies) = spec.ies {
        body.extend_from_slice(ies);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let plen = (body.len() - 2).min(usize::from(u16::MAX)) as u16;
    body[0..2].copy_from_slice(&plen.to_be_bytes());
    body
}
