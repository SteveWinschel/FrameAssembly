//! SEMI E37 HSMS (`hsms`) Layer 7 wire payload builder.
//!
//! Standard: SEMI E37 (High-Speed SECS Message Services, default TCP `5001` to avoid stock Wireshark `5000` `rsl` and `5500` `vnc` clashes).

use alloc::vec::Vec;

use crate::ast::HsmsSpec;
use crate::builders::WireContext;

/// Builds an `hsms` wire payload from `spec` and `payload_bytes`.
pub fn build_hsms_payload(
    _ctx: &WireContext<'_>,
    spec: &HsmsSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let sessionid = spec.sessionid.unwrap_or(0);
    let wbit = spec.wbit.unwrap_or(false);
    let streamnum = spec.streamnum.unwrap_or(0) & 0x7F;
    let function = spec.function.unwrap_or(0);
    let ptype = spec.ptype.unwrap_or(0);
    let stype = spec.stype.unwrap_or(5);
    let systembytes = spec.systembytes.unwrap_or(1);
    let secsdata = spec.secsdata.as_deref().unwrap_or(&[]);
    let msg_len = u32::try_from(10usize.saturating_add(secsdata.len())).unwrap_or(u32::MAX);

    let mut out = Vec::with_capacity(14 + secsdata.len() + payload_bytes.len());
    out.extend_from_slice(&msg_len.to_be_bytes());
    out.extend_from_slice(&sessionid.to_be_bytes());
    out.push((u8::from(wbit) << 7) | streamnum);
    out.push(function);
    out.push(ptype);
    out.push(stype);
    out.extend_from_slice(&systembytes.to_be_bytes());
    out.extend_from_slice(secsdata);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
