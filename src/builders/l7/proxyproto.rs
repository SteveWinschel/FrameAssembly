//! HAProxy PROXY Protocol (v1 and v2) Layer 7 wire payload builder.
//!
//! This module serializes [`ProxyprotoSpec`] into HAProxy PROXY protocol headers sent ahead of
//! proxied application payloads over TCP port `10080`. It supports both the binary v2 format
//! (`\r\n\r\n\x00\r\nQUIT\n` signature, default) with `LOCAL` (`0x20`) or `PROXY` (`0x21`)
//! IPv4/IPv6 endpoint tuples and the ASCII v1 header (`PROXY TCP4 ...` / `PROXY TCP6 ...` /
//! `PROXY UNKNOWN\r\n`).

use alloc::format;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ast::*;
use crate::builders::WireContext;

/// Binary PROXY protocol v2 12-byte signature (`\r\n\r\n\0\r\nQUIT\n`).
const PROXY_V2_SIG: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// Resolves matching `(client_ip, server_ip)` family pairs for PROXY v1/v2 serialization.
fn resolve_proxy_ips(spec: &ProxyprotoSpec) -> (IpAddr, IpAddr) {
    let any_v6 = matches!(spec.client_ip, Some(IpAddr::V6(_)))
        || matches!(spec.server_ip, Some(IpAddr::V6(_)));
    if any_v6 {
        let def_c = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0DB8, 0, 0, 0, 0, 0, 1));
        let def_s = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0DB8, 0, 0, 0, 0, 0, 2));
        let c = match spec.client_ip.unwrap_or(def_c) {
            IpAddr::V4(v4) => IpAddr::V6(v4.to_ipv6_mapped()),
            IpAddr::V6(v6) => IpAddr::V6(v6),
        };
        let s = match spec.server_ip.unwrap_or(def_s) {
            IpAddr::V4(v4) => IpAddr::V6(v4.to_ipv6_mapped()),
            IpAddr::V6(v6) => IpAddr::V6(v6),
        };
        (c, s)
    } else {
        (
            spec.client_ip
                .unwrap_or(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            spec.server_ip
                .unwrap_or(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        )
    }
}

/// Builds a PROXY protocol v1 or v2 header payload from `spec` and optional `payload_bytes`.
pub fn build_proxyproto_payload(
    _ctx: &WireContext,
    spec: &ProxyprotoSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let cport = spec.client_port.unwrap_or(54321);
    let sport = spec.server_port.unwrap_or(80);
    let (cip, sip) = resolve_proxy_ips(spec);

    let mut out = if spec.is_v1 && !spec.is_v2 {
        if spec.is_local {
            b"PROXY UNKNOWN\r\n".to_vec()
        } else {
            let line = match (cip, sip) {
                (IpAddr::V4(src), IpAddr::V4(dst)) => {
                    format!("PROXY TCP4 {src} {dst} {cport} {sport}\r\n")
                }
                (IpAddr::V6(src), IpAddr::V6(dst)) => {
                    format!("PROXY TCP6 {src} {dst} {cport} {sport}\r\n")
                }
                _ => String::from("PROXY UNKNOWN\r\n"),
            };
            line.into_bytes()
        }
    } else {
        let mut v2 = Vec::with_capacity(52);
        v2.extend_from_slice(&PROXY_V2_SIG);
        if spec.is_local {
            v2.push(0x20);
            v2.push(0x00);
            v2.extend_from_slice(&0u16.to_be_bytes());
        } else {
            v2.push(0x21);
            match (cip, sip) {
                (IpAddr::V4(src), IpAddr::V4(dst)) => {
                    v2.push(0x11);
                    v2.extend_from_slice(&12u16.to_be_bytes());
                    v2.extend_from_slice(&src.octets());
                    v2.extend_from_slice(&dst.octets());
                    v2.extend_from_slice(&cport.to_be_bytes());
                    v2.extend_from_slice(&sport.to_be_bytes());
                }
                (IpAddr::V6(src), IpAddr::V6(dst)) => {
                    v2.push(0x21);
                    v2.extend_from_slice(&36u16.to_be_bytes());
                    v2.extend_from_slice(&src.octets());
                    v2.extend_from_slice(&dst.octets());
                    v2.extend_from_slice(&cport.to_be_bytes());
                    v2.extend_from_slice(&sport.to_be_bytes());
                }
                _ => {
                    v2.push(0x00);
                    v2.extend_from_slice(&0u16.to_be_bytes());
                }
            }
        }
        v2
    };

    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
