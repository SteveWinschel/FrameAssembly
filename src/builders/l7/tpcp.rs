//! Alteon Transparent Proxy Cache Protocol (TPCP) (`tpcp`) wire payload builder.
//!
//! Standard: Alteon WebSystems / Radware TPCP (UDP 3121).

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::TpcpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tpcp` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02,
];

/// Builds a `tpcp` wire payload from `spec` and `payload_bytes`.
pub fn build_tpcp_payload(
    _ctx: &WireContext<'_>,
    spec: &TpcpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == TpcpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let tpcpver = spec.tpcpver.unwrap_or(1);
    let srvport = spec.srvport.unwrap_or(80);
    let vport = spec.vport.unwrap_or(0);
    let bodyhex = spec.bodyhex.as_deref().unwrap_or(&[]);
    let cliip = match spec.cliip {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => [10, 0, 0, 1],
    };
    let srvip = match spec.srvip {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => [10, 0, 0, 2],
    };

    let mut out = Vec::with_capacity(20 + bodyhex.len() + payload_bytes.len());
    out.push(tpcpver);
    out.push(spec.tpcptype.unwrap_or(1));
    out.extend_from_slice(&spec.flags.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.ident.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.cliport.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&cliip);
    out.extend_from_slice(&srvip);
    if tpcpver == 2 || srvport != 80 || vport != 0 {
        out.extend_from_slice(&srvport.to_be_bytes());
        out.extend_from_slice(&vport.to_be_bytes());
    }
    out.extend_from_slice(bodyhex);
    out.extend_from_slice(payload_bytes);
    out
}
