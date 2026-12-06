//! Path Computation Element Communication Protocol (RFC 5440 / 8231 / 8664) Layer 3 wire builder.
//!
//! Serializes a [`PcepSpec`] into a PCEP message carried over TCP port `4189` (and SCTP via
//! `transport sctp`). Encodes the 4-byte PCEP common header (`version = 1 << 5`, 8-bit
//! `message-type`, and exact 16-bit big-endian message length) alongside valid OPEN, Keepalive,
//! RP/END-POINTS, SRP/LSP, or CLOSE objects covering stateless and stateful PCE flows.

use crate::ast::*;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Builds a PCEP wire payload over TCP port `4189` and returns `(bytes, 4189)`.
pub fn build_pcep_payload(ctx: &WireContext, spec: &PcepSpec, payload: &[u8]) -> (Vec<u8>, u16) {
    let msg = spec.msg_type.unwrap_or("open");
    let mtype = match msg {
        "keepalive" => 2_u8,
        "pcreq" => 3_u8,
        "pcrep" => 4_u8,
        "close" => 7_u8,
        "pcrpt" => 10_u8,
        "pcupd" => 11_u8,
        "pcinitiate" => 12_u8,
        _ => 1_u8, // Open
    };

    let mut out = Vec::with_capacity(48 + payload.len());
    out.push(0x20); // Version 1 (1 << 5), Flags 0
    out.push(mtype);
    out.extend_from_slice(&0_u16.to_be_bytes()); // Length placeholder

    match mtype {
        1 => {
            // OPEN object: class=1, OT=1 (0x10), len=8, ver=1 (0x20), keepalive, deadtimer, sid
            out.extend_from_slice(&[
                1,
                0x10,
                0,
                8,
                0x20,
                spec.keepalive.unwrap_or(30),
                spec.deadtimer.unwrap_or(120),
                spec.sid.unwrap_or(0),
            ]);
        }
        2 => {
            // Keepalive carries no body objects.
        }
        3 => {
            // RP object (class=2, OT=1, len=12) + END-POINTS object
            out.extend_from_slice(&[2, 0x10, 0, 12, 0, 0, 0, 0]);
            out.extend_from_slice(&1_u32.to_be_bytes()); // Request-ID = 1
            match (ctx.src_ip, ctx.dst_ip) {
                (IpAddr::V6(s), IpAddr::V6(d)) => {
                    out.extend_from_slice(&[4, 0x20, 0, 36]);
                    out.extend_from_slice(&s.octets());
                    out.extend_from_slice(&d.octets());
                }
                _ => {
                    let s = match ctx.src_ip {
                        IpAddr::V4(v) => v,
                        IpAddr::V6(_) => Ipv4Addr::new(10, 0, 0, 1),
                    };
                    let d = match ctx.dst_ip {
                        IpAddr::V4(v) => v,
                        IpAddr::V6(_) => Ipv4Addr::new(10, 0, 0, 2),
                    };
                    out.extend_from_slice(&[4, 0x10, 0, 12]);
                    out.extend_from_slice(&s.octets());
                    out.extend_from_slice(&d.octets());
                }
            }
        }
        4 => {
            // PCRep carries RP object
            out.extend_from_slice(&[2, 0x10, 0, 12, 0, 0, 0, 0]);
            out.extend_from_slice(&1_u32.to_be_bytes());
        }
        7 => {
            // CLOSE object: class=15, OT=1, len=8, reason=1 (No explanation)
            out.extend_from_slice(&[15, 0x10, 0, 8, 0, 0, 0, 1]);
        }
        10..=12 => {
            // SRP object (class=33, OT=1, len=12, SRP-ID=1) + LSP object (class=32, OT=1, len=8, PLSP-ID=1)
            out.extend_from_slice(&[33, 0x10, 0, 12, 0, 0, 0, 0]);
            out.extend_from_slice(&1_u32.to_be_bytes());
            out.extend_from_slice(&[32, 0x10, 0, 8]);
            out.extend_from_slice(&(1_u32 << 12).to_be_bytes());
        }
        _ => {
            let _ = (Ipv6Addr::UNSPECIFIED,);
        }
    }

    if !payload.is_empty() {
        out.extend_from_slice(payload);
    }

    let len = u16::try_from(out.len()).unwrap_or(u16::MAX).to_be_bytes();
    out[2] = len[0];
    out[3] = len[1];

    (out, 4189)
}
