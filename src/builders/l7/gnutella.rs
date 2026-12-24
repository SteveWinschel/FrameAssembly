//! Gnutella P2P Protocol (`gnutella`) wire payload builder.
//!
//! Standard: Gnutella v0.4 / v0.6 Protocol (TCP 6346).

use alloc::format;
use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::GnutellaSpec;
use crate::builders::WireContext;

/// Default Gnutella Pong IPv4 address (`10.0.0.1`).
pub(crate) const DEFAULT_PONG_IP: [u8; 4] = [10, 0, 0, 1];

/// Builds a `gnutella` wire payload from `spec` and `payload_bytes`.
pub fn build_gnutella_payload(
    _ctx: &WireContext<'_>,
    spec: &GnutellaSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mode = spec.mode.unwrap_or("handshake");
    let desctype = spec.desctype.unwrap_or(0);

    if mode == "handshake" && desctype == 0 {
        let ver = spec.version.unwrap_or("0.6");
        let text = format!("GNUTELLA CONNECT/{ver}\r\n\r\n");
        let mut body = Vec::with_capacity(text.len() + payload_bytes.len());
        body.extend_from_slice(text.as_bytes());
        if !payload_bytes.is_empty() {
            body.extend_from_slice(payload_bytes);
        }
        return body;
    }

    let mut descid = [0u8; 16];
    if let Some(src) = &spec.descid {
        let n = src.len().min(16);
        descid[..n].copy_from_slice(&src[..n]);
    }
    let dtype = match mode {
        "ping" => 0x00,
        "pong" => 0x01,
        "push" => 0x40,
        "query" => 0x80,
        _ => desctype,
    };
    let gttl = spec.gttl.unwrap_or(7);
    let hops = spec.hops.unwrap_or(0);
    let pongport = spec.pongport.unwrap_or(6346);
    let pongip = match spec.pongip {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => DEFAULT_PONG_IP,
    };
    let files = spec.files.unwrap_or(0);
    let kbytes = spec.kbytes.unwrap_or(0);
    let search = spec.search.unwrap_or("");

    let mut desc_body = Vec::new();
    match dtype {
        0x01 => {
            desc_body.extend_from_slice(&pongport.to_le_bytes());
            desc_body.extend_from_slice(&pongip);
            desc_body.extend_from_slice(&files.to_le_bytes());
            desc_body.extend_from_slice(&kbytes.to_le_bytes());
        }
        0x40 => {
            desc_body.resize(16, 0u8);
            desc_body.extend_from_slice(&0u32.to_le_bytes());
            desc_body.extend_from_slice(&pongip);
            desc_body.extend_from_slice(&pongport.to_le_bytes());
        }
        0x80 => {
            desc_body.extend_from_slice(&0u16.to_le_bytes());
            desc_body.extend_from_slice(search.as_bytes());
            desc_body.push(0);
        }
        _ => {}
    }

    let plen = u32::try_from(desc_body.len()).unwrap_or(u32::MAX);
    let mut body = Vec::with_capacity(23 + desc_body.len() + payload_bytes.len());
    body.extend_from_slice(&descid);
    body.push(dtype);
    body.push(gttl);
    body.push(hops);
    body.extend_from_slice(&plen.to_le_bytes());
    body.extend_from_slice(&desc_body);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
