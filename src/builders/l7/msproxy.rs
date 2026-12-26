//! Microsoft Proxy Protocol (`msproxy`) Layer 7 wire payload builder.
//!
//! Standard: Microsoft WinSock Proxy Control Protocol (UDP 1745).

use alloc::vec::Vec;
use core::net::Ipv4Addr;

use crate::ast::MsproxySpec;
use crate::builders::WireContext;

/// Default server IPv4 address.
const DEFAULT_SERVER_ADDR: Ipv4Addr = Ipv4Addr::UNSPECIFIED;

/// Builds a `msproxy` wire payload from `spec` and `payload_bytes`.
pub fn build_msproxy_payload(
    _ctx: &WireContext<'_>,
    spec: &MsproxySpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(44 + payload_bytes.len());
    body.extend_from_slice(&spec.clientid.unwrap_or(1).to_le_bytes());
    body.extend_from_slice(&spec.version.unwrap_or(0).to_le_bytes());
    body.extend_from_slice(&spec.serverid.unwrap_or(0).to_le_bytes());
    body.push(spec.serverack.unwrap_or(0));
    body.push(spec.clientack.unwrap_or(0));
    body.push(spec.seqnum.unwrap_or(0));
    body.push(0x00);
    body.extend_from_slice(&spec.command.unwrap_or(0).to_le_bytes());
    body.extend_from_slice(&[0x00, 0x00]);
    let srv_ip = spec
        .serveraddr
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .unwrap_or(DEFAULT_SERVER_ADDR);
    body.extend_from_slice(&srv_ip.octets());
    body.extend_from_slice(&spec.serverport.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.bindport.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&[0u8; 16]);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
