//! Lenbrook Service Discovery Protocol (LSDP) (`lsdp`) wire payload builder.
//!
//! Standard: Lenbrook BluOS Service Discovery (UDP `11430`).

use crate::ast::LsdpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

/// Parses an LSDP message type keyword or numeric byte.
fn parse_msgtype(val: &str) -> u8 {
    match val {
        "query" => b'Q',
        "announce" => b'A',
        "delete" => b'R',
        other => other.parse::<u8>().unwrap_or(b'Q'),
    }
}

/// Builds an `lsdp` wire payload from `spec` and `payload_bytes`.
pub fn build_lsdp_payload(
    _ctx: &WireContext<'_>,
    spec: &LsdpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let hdrlen = spec.hdrlen.unwrap_or(6);
    let version = spec.version.unwrap_or(1);
    let has_rec = spec.nodeid.is_some_and(|s| !s.is_empty())
        || spec.addr.is_some_and(|s| !s.is_empty())
        || spec.txtkey.is_some_and(|s| !s.is_empty())
        || spec.data.as_deref().is_some_and(|b| !b.is_empty())
        || spec.msgtype.is_some()
        || spec.count.is_some_and(|c| c != 0);

    let mut out = Vec::with_capacity(64 + payload_bytes.len());
    out.push(hdrlen);
    out.extend_from_slice(b"LSDP");
    out.push(version);
    if !has_rec {
        out.push(0x00);
        out.extend_from_slice(payload_bytes);
        return out;
    }

    let msgtype = spec.msgtype.map_or(b'Q', parse_msgtype);
    let count = spec.count.unwrap_or(1);
    out.push(msgtype);
    out.push(count);
    out.extend_from_slice(&spec.classid.unwrap_or(1).to_be_bytes());
    if let Some(d) = spec.data.as_deref().filter(|b| !b.is_empty()) {
        out.extend_from_slice(d);
    } else {
        let nid = spec.nodeid.unwrap_or("").as_bytes();
        out.push(nid.len().min(usize::from(u8::MAX)) as u8);
        out.extend_from_slice(&nid[..nid.len().min(usize::from(u8::MAX))]);
        let ip = spec
            .addr
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        out.extend_from_slice(&ip.octets());
        let tk = spec.txtkey.unwrap_or("").as_bytes();
        let tv = spec.txtval.unwrap_or("").as_bytes();
        if !tk.is_empty() {
            out.push(1);
            out.push(tk.len().min(usize::from(u8::MAX)) as u8);
            out.extend_from_slice(&tk[..tk.len().min(usize::from(u8::MAX))]);
            out.push(tv.len().min(usize::from(u8::MAX)) as u8);
            out.extend_from_slice(&tv[..tv.len().min(usize::from(u8::MAX))]);
        } else {
            out.push(0);
        }
    }
    out.extend_from_slice(payload_bytes);
    out
}
