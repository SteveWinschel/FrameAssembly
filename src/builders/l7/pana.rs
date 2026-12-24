//! PANA (Protocol for Carrying Authentication for Network Access) (`pana`) wire payload builder.
//!
//! Standard: RFC 5191 (UDP `716`).

use crate::ast::PanaSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Parses a PANA message type keyword or numeric `u16`.
fn parse_msgtype(val: &str) -> u16 {
    match val {
        "pci" => 1,
        "par" | "pan" => 2,
        "ptr" | "pta" => 3,
        "pnr" | "pna" => 4,
        other => other.parse::<u16>().unwrap_or(1),
    }
}

/// Builds a `pana` wire payload from `spec` and `payload_bytes`.
pub fn build_pana_payload(
    _ctx: &WireContext<'_>,
    spec: &PanaSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut flags = spec.flags.unwrap_or(0x8000);
    if let Some(r) = spec.request {
        if r {
            flags |= 0x8000;
        } else {
            flags &= !0x8000;
        }
    }
    if let Some(s) = spec.start {
        if s {
            flags |= 0x4000;
        } else {
            flags &= !0x4000;
        }
    }
    if let Some(c) = spec.complete {
        if c {
            flags |= 0x2000;
        } else {
            flags &= !0x2000;
        }
    }
    if let Some(a) = spec.auth {
        if a {
            flags |= 0x1000;
        } else {
            flags &= !0x1000;
        }
    }
    if let Some(p) = spec.ping {
        if p {
            flags |= 0x0800;
        } else {
            flags &= !0x0800;
        }
    }
    let msgtype = spec.msgtype.map_or(1, parse_msgtype);
    let avps = spec.avps.as_deref().unwrap_or(&[]);
    let msg_len = 16usize
        .saturating_add(avps.len())
        .min(usize::from(u16::MAX)) as u16;

    let mut out = Vec::with_capacity(usize::from(msg_len) + payload_bytes.len());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&msg_len.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&msgtype.to_be_bytes());
    out.extend_from_slice(&spec.sessionid.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.seqno.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(avps);
    out.extend_from_slice(payload_bytes);
    out
}
