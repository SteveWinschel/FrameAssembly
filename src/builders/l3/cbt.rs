//! Core-Based Trees (CBTv2) Multicast Routing (`cbt`) Layer 3 wire payload builder.
//!
//! Standard: RFC 2189 (IANA 7).

use alloc::vec::Vec;

use crate::ast::CbtSpec;
use crate::builders::WireContext;
use crate::builders::carriers::internet_checksum;

/// Default zero-modifier `cbt` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x02, 0x00, 0x00, 0x00, 0xFD, 0xFF, 0x00, 0x00];

/// Builds a `cbt` wire payload from `spec` and `payload_bytes`.
pub fn build_cbt_payload(_ctx: &WireContext<'_>, spec: &CbtSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let version = spec.version.unwrap_or(2);
    let mtype = spec.mtype.unwrap_or(0);
    let reserved = spec.reserved.unwrap_or(0);
    let cbtdata = spec.cbtdata.as_deref().unwrap_or(&DEFAULT_BODY[6..]);
    let mut body = Vec::with_capacity(6 + cbtdata.len() + payload_bytes.len());
    body.push(version);
    body.push(mtype);
    body.extend_from_slice(&reserved.to_be_bytes());
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(cbtdata);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let csum = match spec.checksum {
        Some(c) if c != 0 => c,
        _ => internet_checksum(&body),
    };
    body[4..6].copy_from_slice(&csum.to_be_bytes());
    body
}
