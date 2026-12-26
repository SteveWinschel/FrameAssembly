//! Ettus USRP Hardware Driver (UHD Control) (`uhd`) Layer 7 wire payload builder.
//!
//! Standard: Ettus Research USRP UHD UDP Control Protocol (UDP 49152/49153).

use core::net::Ipv4Addr;

use alloc::vec::Vec;

use crate::ast::UhdSpec;
use crate::builders::WireContext;

/// Default zero-modifier `uhd` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `uhd` wire payload from `spec` and `payload_bytes`.
pub fn build_uhd_payload(_ctx: &WireContext<'_>, spec: &UhdSpec, payload_bytes: &[u8]) -> Vec<u8> {
    if *spec == UhdSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(&[]);
    let ip = spec.ipaddr.unwrap_or(Ipv4Addr::UNSPECIFIED);
    let mut out = Vec::with_capacity(16 + data.len() + payload_bytes.len());
    out.extend_from_slice(&spec.version.unwrap_or(1).to_le_bytes());
    out.extend_from_slice(&spec.id.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.seqnum.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&ip.octets());
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
