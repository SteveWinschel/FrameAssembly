//! IS-IS over IPv4 (`isisipv4`) Layer 3 wire payload builder.
//!
//! Standard: RFC 5303 / ISO/IEC 10589 (IANA 124).

use alloc::vec::Vec;

use crate::ast::Isisipv4Spec;
use crate::builders::WireContext;

/// Default zero-modifier `isisipv4` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x83, 0x14, 0x01, 0x00, 0x11, 0x01, 0x00, 0x00, 0x03, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x00,
    0x0A, 0x00, 0x14, 0x01,
];

/// Builds a `isisipv4` wire payload from `spec` and `payload_bytes`.
pub fn build_isisipv4_payload(
    _ctx: &WireContext<'_>,
    spec: &Isisipv4Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(v) = spec.irpd {
        body[0] = v;
    }
    if let Some(v) = spec.hdrlen {
        body[1] = v;
    }
    if let Some(v) = spec.version {
        body[2] = v;
    }
    if let Some(v) = spec.idlen {
        body[3] = v;
    }
    if let Some(v) = spec.pdutype {
        body[4] = v;
    }
    if let Some(v) = spec.circtype {
        body[8] = v;
    }
    if let Some(sid) = spec.sysid.as_deref() {
        let n = sid.len().min(6);
        body[9..9 + n].copy_from_slice(&sid[..n]);
    }
    if let Some(v) = spec.holdtime {
        body[15..17].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.pdulen {
        body[17..19].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.localcid {
        body[19] = v;
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
