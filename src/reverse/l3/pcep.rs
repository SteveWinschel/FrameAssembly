//! Path Computation Element Communication Protocol (RFC 5440 / 8231 / 8664) decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for PCEP (`pcep`) control
//! messages over TCP port `4189`. It validates the 4-byte PCEP version `1` common header and
//! message length, dispatches stateless/stateful message types (`open`, `keepalive`, `pcreq`,
//! `pcrep`, `close`, `pcrpt`, `pcupd`, `pcinitiate`), and decodes OPEN `sid`, `keepalive`, and `deadtimer`.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, be_u16, push_if, sd};

/// Decompiles a PCEP TCP payload (port `4189`) into a [`ProtocolDissection`].
pub(crate) fn dissect_pcep(b: &[u8]) -> Option<ProtocolDissection> {
    if b.len() < 4 || (b[0] >> 5) != 1 {
        return None;
    }
    let mtype = b[1];
    let msg_len = usize::from(be_u16(b, 2));
    if msg_len < 4 || msg_len > b.len() {
        return None;
    }
    let msg = match mtype {
        1 => "open",
        2 => "keepalive",
        3 => "pcreq",
        4 => "pcrep",
        7 => "close",
        10 => "pcrpt",
        11 => "pcupd",
        12 => "pcinitiate",
        _ => return None,
    };

    let mut t = String::from("pcep");
    if msg != "open" {
        t.push(' ');
        t.push_str(msg);
    }

    let consumed = match mtype {
        1 => {
            if msg_len >= 12 && b[4] == 1 && (b[5] >> 4) == 1 && be_u16(b, 6) >= 8 {
                let ka = *b.get(9)?;
                let dt = *b.get(10)?;
                let sid = *b.get(11)?;
                push_if(&mut t, "sid", sid, 0);
                push_if(&mut t, "keepalive", ka, 30);
                push_if(&mut t, "deadtimer", dt, 120);
                12usize
            } else {
                4usize
            }
        }
        2 => 4usize,
        3 => {
            // RP (12B) + IPv4 (12B) or IPv6 (36B) END-POINTS object
            if msg_len >= 28 && b[4] == 2 && b[16] == 4 {
                let ep_len = usize::from(be_u16(b, 18));
                if (ep_len == 12 || ep_len == 36) && 16 + ep_len <= msg_len {
                    16 + ep_len
                } else {
                    4
                }
            } else {
                4
            }
        }
        4 => {
            if msg_len >= 16 && b[4] == 2 && be_u16(b, 6) == 12 {
                16usize
            } else {
                4usize
            }
        }
        7 => {
            if msg_len >= 12 && b[4] == 15 && be_u16(b, 6) == 8 {
                12usize
            } else {
                4usize
            }
        }
        10..=12 if msg_len >= 24 && b[4] == 33 && b[16] == 32 => 24usize,
        10..=12 => 4usize,
        _ => 4usize,
    };

    let rem = b.get(consumed.min(msg_len)..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Pcep, t, rem))
}
