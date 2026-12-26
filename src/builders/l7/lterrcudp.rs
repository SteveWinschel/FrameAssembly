//! 3GPP LTE RRC over UDP (`lterrcudp`) Layer 7 wire payload builder.
//!
//! Standard: 3GPP TS 36.331 (E-UTRA RRC Unaligned PER over UDP).

use alloc::vec::Vec;

use crate::ast::LterrcudpSpec;
use crate::builders::WireContext;

/// Builds an `lterrcudp` wire payload from `spec` and `payload_bytes`.
pub fn build_lterrcudp_payload(
    _ctx: &WireContext<'_>,
    spec: &LterrcudpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let channel = spec.channel.unwrap_or(0);
    let uper = spec.uperbytes.as_deref().unwrap_or(&[]);
    let uper_len = u16::try_from(uper.len()).unwrap_or(u16::MAX);

    let mut out = Vec::with_capacity(4 + usize::from(uper_len) + payload_bytes.len());
    out.push(channel);
    out.push(0);
    out.extend_from_slice(&uper_len.to_be_bytes());
    out.extend_from_slice(&uper[..usize::from(uper_len)]);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
