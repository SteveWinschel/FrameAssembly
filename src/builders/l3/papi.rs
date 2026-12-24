//! Aruba Process Application Programming Interface (PAPI) (`papi`) wire builder.
//!
//! Standard: Aruba PAPI (UDP 8211).

use crate::ast::PapiSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Default zero-modifier `papi` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x49, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `papi` wire payload from `spec` and `payload_bytes`.
pub fn build_papi_payload(
    _ctx: &WireContext<'_>,
    spec: &PapiSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(48 + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(m) = spec.magic {
        body[0..2].copy_from_slice(&m.to_be_bytes());
    }
    if let Some(v) = spec.version {
        body[2..4].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(s) = spec.seqno {
        body[4..8].copy_from_slice(&s.to_be_bytes());
    }
    if let Some(IpAddr::V4(v4)) = spec.srcipval {
        body[8..12].copy_from_slice(&v4.octets());
    }
    if let Some(IpAddr::V4(v4)) = spec.dstipval {
        body[12..16].copy_from_slice(&v4.octets());
    }
    if let Some(p) = spec.srcportval {
        body[16..18].copy_from_slice(&p.to_be_bytes());
    }
    if let Some(p) = spec.dstportval {
        body[18..20].copy_from_slice(&p.to_be_bytes());
    }
    if let Some(f) = spec.flags {
        body[20..22].copy_from_slice(&f.to_be_bytes());
    }
    let pay_bytes = spec.body.as_deref().unwrap_or(&[]);
    let paylen = spec.paylen.unwrap_or(pay_bytes.len() as u16);
    body[22..24].copy_from_slice(&paylen.to_be_bytes());
    if !pay_bytes.is_empty() {
        body.extend_from_slice(pay_bytes);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
