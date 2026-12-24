//! Cisco Interior Gateway Routing Protocol (IGRP) (`igrp`) wire builder.
//!
//! Standard: Cisco IGRP Specification (IANA IP Proto 9).

use crate::ast::IgrpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Builds a `igrp` wire payload from `spec` and `payload_bytes`.
pub fn build_igrp_payload(
    _ctx: &WireContext<'_>,
    spec: &IgrpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let ver = spec.version.unwrap_or(1) & 0x0F;
    let mut opcode = spec.opcode.unwrap_or(1) & 0x0F;
    if spec.update == Some(true) {
        opcode = 1;
    }
    if spec.request == Some(true) {
        opcode = 2;
    }
    let edition = spec.edition.unwrap_or(0);
    let asn = spec.asn.unwrap_or(100);
    let has_route = spec.routeip.is_some();
    let interior = spec.interior.unwrap_or(u16::from(has_route));
    let system = spec.system.unwrap_or(0);
    let exterior = spec.exterior.unwrap_or(0);
    let mut body = Vec::with_capacity(26 + payload_bytes.len());
    body.push((ver << 4) | opcode);
    body.push(edition);
    body.extend_from_slice(&asn.to_be_bytes());
    body.extend_from_slice(&interior.to_be_bytes());
    body.extend_from_slice(&system.to_be_bytes());
    body.extend_from_slice(&exterior.to_be_bytes());
    body.extend_from_slice(&[0, 0]);
    if let Some(IpAddr::V4(v4)) = spec.routeip {
        let oct = v4.octets();
        body.extend_from_slice(&oct[..3]);
        let delay = spec.delay.unwrap_or(100);
        let bw = spec.bandwidth.unwrap_or(1000);
        body.push((delay >> 16) as u8);
        body.push((delay >> 8) as u8);
        body.push(delay as u8);
        body.push((bw >> 16) as u8);
        body.push((bw >> 8) as u8);
        body.push(bw as u8);
        body.extend_from_slice(&[0, spec.reliability.unwrap_or(255), 1, 0, 0]);
    }
    let csum = spec
        .checksum
        .unwrap_or_else(|| crate::builders::carriers::internet_checksum(&body));
    body[10..12].copy_from_slice(&csum.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
