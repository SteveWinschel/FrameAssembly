//! HAProxy PROXY Protocol (v1/v2) (`proxy`) Layer 7 wire payload builder.
//!
//! Standard: HAProxy PROXY Protocol Specification v1 & v2 (haproxy.org/download/2.8/doc/proxy-protocol.txt).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::Ipv4Addr;

use crate::ast::ProxySpec;
use crate::builders::WireContext;

/// HAProxy PROXY protocol v2 12-byte binary signature.
pub(crate) const PROXY_V2_SIG: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];
/// Default proxied source IPv4 address.
pub(crate) const DEFAULT_SRC_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
/// Default proxied destination IPv4 address.
pub(crate) const DEFAULT_DST_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

/// Builds a `proxy` wire payload from `spec` and `payload_bytes`.
pub fn build_proxy_payload(
    _ctx: &WireContext<'_>,
    spec: &ProxySpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(2);
    let family = spec.family.unwrap_or(1);
    let proto = spec.proto.unwrap_or(1);
    let srcip = spec.srcip.unwrap_or(DEFAULT_SRC_IP);
    let dstip = spec.dstip.unwrap_or(DEFAULT_DST_IP);
    let srcport = spec.srcportnum.unwrap_or(12345);
    let dstport = spec.dstportnum.unwrap_or(80);
    let mut body = Vec::with_capacity(48 + payload_bytes.len());
    if version == 1 {
        let mut line = String::new();
        if family == 0 {
            line.push_str("PROXY UNKNOWN\r\n");
        } else {
            let label = if proto == 2 { "UDP4" } else { "TCP4" };
            let _ = write!(
                line,
                "PROXY {label} {srcip} {dstip} {srcport} {dstport}\r\n"
            );
        }
        body.extend_from_slice(line.as_bytes());
    } else {
        let cmd = spec.command.unwrap_or(1) & 0x0F;
        let len = spec.length.unwrap_or(12);
        body.extend_from_slice(&PROXY_V2_SIG);
        body.push((2u8 << 4) | cmd);
        body.push(((family & 0x0F) << 4) | (proto & 0x0F));
        body.extend_from_slice(&len.to_be_bytes());
        body.extend_from_slice(&srcip.octets());
        body.extend_from_slice(&dstip.octets());
        body.extend_from_slice(&srcport.to_be_bytes());
        body.extend_from_slice(&dstport.to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
