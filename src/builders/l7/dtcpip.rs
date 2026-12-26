//! DTCP-IP Content Protection Protocol (`dtcpip`) Layer 7 wire payload builder.
//!
//! Standard: DTLA DTCP-IP Specification (TCP).

use alloc::vec::Vec;

use crate::ast::DtcpipSpec;
use crate::builders::WireContext;

/// Default 5-byte zero AKE exchange body.
pub(crate) const DEFAULT_AKE_BODY: &[u8] = &[0x00; 5];

/// Builds a `dtcpip` wire payload from `spec` and `payload_bytes`.
pub fn build_dtcpip_payload(
    _ctx: &WireContext<'_>,
    spec: &DtcpipSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let body_bytes = spec.body.as_deref().unwrap_or(DEFAULT_AKE_BODY);
    let length = spec.length.unwrap_or_else(|| {
        u16::try_from(3usize.saturating_add(body_bytes.len())).unwrap_or(u16::MAX)
    });
    let ctype = spec.ctype.unwrap_or(0) & 0x0F;
    let category = spec.category.unwrap_or(0) & 0x0F;
    let mut out = Vec::with_capacity(6 + body_bytes.len() + payload_bytes.len());
    out.push(spec.typeid.unwrap_or(1));
    out.extend_from_slice(&length.to_be_bytes());
    out.push((ctype << 4) | category);
    out.push(spec.akeid.unwrap_or(0));
    out.push(spec.subfunc.unwrap_or(0));
    out.extend_from_slice(body_bytes);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
