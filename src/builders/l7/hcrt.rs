//! Hotline Command-Response Transaction (`hcrt`) Layer 7 wire payload builder.
//!
//! Standard: Wireshark HCrt Dissector Spec (UDP 47000 / EtherType 0xF052).

use alloc::vec::Vec;

use crate::ast::HcrtSpec;
use crate::builders::WireContext;

/// Builds an `hcrt` wire payload from `spec` and `payload_bytes`.
pub fn build_hcrt_payload(
    _ctx: &WireContext<'_>,
    spec: &HcrtSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let tag = spec.tag.unwrap_or(1) & 0x0F;
    let msgtype = spec.msgtype.unwrap_or(0) & 0x03;
    let addrmode = spec.addrmode.unwrap_or(0).min(1);
    let discop = spec.discop.unwrap_or(false);
    let firsten = spec.firsten.unwrap_or(0) & 0x0F;
    let low_en = if msgtype >= 2 {
        spec.respcode.or(spec.lasten).unwrap_or(0) & 0x0F
    } else {
        spec.lasten.or(spec.respcode).unwrap_or(0) & 0x0F
    };
    let adl = u16::from(spec.adl.unwrap_or(0));
    let lastmsg = spec.lastmsg.unwrap_or(true);
    let addr = spec.addr.unwrap_or(0);
    let data = spec.data.unwrap_or(0);

    let b0 = tag | (msgtype << 4) | (addrmode << 6) | if discop { 0x80 } else { 0 };
    let b1 = (firsten << 4) | low_en;
    let adl_word = (adl & 0x0FFF) | if lastmsg { 0x8000 } else { 0 };

    let use_u64_data = addrmode == 1 && data > u64::from(u32::MAX);
    let mut out = Vec::with_capacity(if use_u64_data { 20 } else { 16 } + payload_bytes.len());
    out.push(b0);
    out.push(b1);
    out.extend_from_slice(&adl_word.to_le_bytes());
    if addrmode == 1 {
        out.extend_from_slice(&addr.to_le_bytes());
        if use_u64_data {
            out.extend_from_slice(&data.to_le_bytes());
        } else {
            out.extend_from_slice(&u32::try_from(data).unwrap_or(u32::MAX).to_le_bytes());
        }
    } else {
        out.extend_from_slice(&u32::try_from(addr).unwrap_or(u32::MAX).to_le_bytes());
        out.extend_from_slice(&data.to_le_bytes());
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
