//! AUTOSAR Bus Mirroring Protocol (`busmirroring`) Layer 7 wire payload builder.
//!
//! Standard: AUTOSAR R20-11 Specification of Bus Mirroring (UDP 30511).

use alloc::vec::Vec;

use crate::ast::BusmirroringSpec;
use crate::builders::WireContext;

/// Builds a `busmirroring` wire payload from `spec` and `payload_bytes`.
pub fn build_busmirroring_payload(
    _ctx: &WireContext<'_>,
    spec: &BusmirroringSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let has_item = spec.nettype.is_some()
        || spec.netid.is_some()
        || spec.canid.is_some()
        || spec.dlc.is_some()
        || spec.data.is_some();
    let data = spec.data.as_deref().unwrap_or(&[]);
    let item_len = if has_item {
        7usize.saturating_add(data.len())
    } else {
        0
    };
    let datalen = spec
        .datalen
        .unwrap_or_else(|| u16::try_from(item_len).unwrap_or(u16::MAX));
    let sec_be = spec.sec.unwrap_or(0).to_be_bytes();

    let mut body = Vec::with_capacity(14 + item_len + payload_bytes.len());
    body.push(spec.version.unwrap_or(1));
    body.push(spec.seqno.unwrap_or(1));
    body.extend_from_slice(&sec_be[2..8]);
    body.extend_from_slice(&spec.nsec.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&datalen.to_be_bytes());
    if has_item {
        let dlc = spec
            .dlc
            .unwrap_or_else(|| u8::try_from(data.len().min(64)).unwrap_or(64));
        body.push(spec.nettype.unwrap_or(0));
        body.push(spec.netid.unwrap_or(0));
        body.extend_from_slice(&spec.canid.unwrap_or(0).to_be_bytes());
        body.push(dlc);
        body.extend_from_slice(data);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
