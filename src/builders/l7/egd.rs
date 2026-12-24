//! GE Fanuc Ethernet Global Data (`egd`) wire payload builder.
//!
//! Standard: GE Fanuc / Emerson EGD Specification (UDP 18246).

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::EgdSpec;
use crate::builders::WireContext;

/// Default EGD producer IPv4 address (`10.0.0.1`).
pub(crate) const DEFAULT_PRODUCER_IP: [u8; 4] = [10, 0, 0, 1];
/// Default EGD sample epoch timestamp seconds (`1700000000`).
pub(crate) const DEFAULT_SEC: u32 = 1_700_000_000;
/// Default EGD exchange payload bytes.
pub(crate) const DEFAULT_DATA: &[u8] = &[0x00, 0x00, 0x00, 0x00];

/// Builds a `egd` wire payload from `spec` and `payload_bytes`.
pub fn build_egd_payload(_ctx: &WireContext<'_>, spec: &EgdSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let pdutype = spec.pdutype.unwrap_or(13);
    let version = spec.version.unwrap_or(1);
    let requestid = spec.requestid.unwrap_or(1);
    let producerid = match spec.producerid {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => DEFAULT_PRODUCER_IP,
    };
    let exchangeid = spec.exchangeid.unwrap_or(1);
    let sec = spec.sec.unwrap_or(DEFAULT_SEC);
    let nsec = spec.nsec.unwrap_or(0);
    let status = spec.status.unwrap_or(1);
    let configsig = spec.configsig.unwrap_or(0);
    let reserved = spec.reserved.unwrap_or(0);
    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);

    let mut body = Vec::with_capacity(32 + data.len() + payload_bytes.len());
    body.push(pdutype);
    body.push(version);
    body.extend_from_slice(&requestid.to_le_bytes());
    body.extend_from_slice(&producerid);
    body.extend_from_slice(&exchangeid.to_le_bytes());
    body.extend_from_slice(&sec.to_le_bytes());
    body.extend_from_slice(&nsec.to_le_bytes());
    body.extend_from_slice(&status.to_le_bytes());
    body.extend_from_slice(&configsig.to_le_bytes());
    body.extend_from_slice(&reserved.to_le_bytes());
    body.extend_from_slice(data);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
