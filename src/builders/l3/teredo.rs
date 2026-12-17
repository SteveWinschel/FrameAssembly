//! Teredo IPv6-over-UDP Tunneling (RFC 4380) Layer 3 wire builder.
//!
//! Synthesizes RFC 4380 Teredo IPv6-over-UDP tunneling packets over UDP destination port `3544`.
//! Conditionally prepends the 13-byte RFC 4380 Authentication Header (`0x0001`) and 8-byte
//! Origin Indication Header (`0x0000`, bitwise-inverted UDP port and IPv4 address), followed by
//! a valid 40-byte Version `6` IPv6 header (`Next Header = 59` No Next Header, `Hop Limit = 64`)
//! and optional encapsulated inner payload octets.
//!
//! Canonical `.frasm` syntax:
//! `a -> b teredo [auth | origin] [clientport <u16>] [clientip <ip>] [inneripv6 <ip>]`

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ast::TeredoSpec;
use crate::builders::WireContext;

/// Builds an RFC 4380 Teredo tunnel UDP payload and returns `(bytes, 3544)`.
pub fn build_teredo_payload(
    _ctx: &WireContext,
    spec: &TeredoSpec,
    payload: &[u8],
) -> (Vec<u8>, u16) {
    let payload_len_u16 = payload.len().min(usize::from(u16::MAX)) as u16;
    let include_origin =
        spec.has_origin || spec.client_port.is_some() || spec.client_ip.is_some();
    let client_port = spec.client_port.unwrap_or(12345);
    let client_ip = match spec.client_ip {
        Some(IpAddr::V4(v4)) => v4,
        _ => Ipv4Addr::new(192, 0, 2, 1),
    };
    let inner_dst = match spec.inner_ipv6 {
        Some(IpAddr::V6(v6)) => v6,
        Some(IpAddr::V4(v4)) => v4.to_ipv6_mapped(),
        None => Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
    };
    let inner_src = Ipv6Addr::new(0x2001, 0x0000, 0xc000, 0x0201, 0, 0, 0, 1);

    let mut out = Vec::with_capacity(64 + usize::from(payload_len_u16));
    if spec.has_auth {
        // RFC 4380 §5.2.2 Authentication Header: 0x0001, ID-len=0, AU-len=0, 8B Nonce, Conf=0.
        out.extend_from_slice(&0x0001_u16.to_be_bytes());
        out.push(0x00);
        out.push(0x00);
        out.extend_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
        out.push(0x00);
    }
    if include_origin {
        // RFC 4380 §5.2.1 Origin Indication Header: 0x0000, Port ^ 0xFFFF, IPv4 ^ 0xFFFFFFFF.
        out.extend_from_slice(&0x0000_u16.to_be_bytes());
        out.extend_from_slice(&(client_port ^ 0xFFFF).to_be_bytes());
        for oct in client_ip.octets() {
            out.push(oct ^ 0xFF);
        }
    }

    // 40-byte encapsulated inner IPv6 header (Ver=6, NH=59 No Next Header, Hop Limit=64).
    out.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    out.extend_from_slice(&payload_len_u16.to_be_bytes());
    out.push(59);
    out.push(64);
    out.extend_from_slice(&inner_src.octets());
    out.extend_from_slice(&inner_dst.octets());

    if !payload.is_empty() {
        out.extend_from_slice(&payload[..usize::from(payload_len_u16)]);
    }
    (out, 3544)
}
