//! High-availability Seamless Redundancy (`hsr`, IEC 62439-3 Chapter 5) Layer 2 decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for IEC 62439-3 Clause 5
//! High-availability Seamless Redundancy (`hsr`) frames carried over Ethernet II (`EtherType =
//! 0x892F`). It validates the 6-byte HSR tag, extracts the 4-bit `Path` (`netid` / `pathid`),
//! 16-bit sequence number (`seqnum`), and encapsulated 16-bit `innerethertype`, and preserves
//! any inner payload bytes while eliding default values.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, be_u16, push_hex, push_if, sd};

/// Decompiles an IEC 62439-3 `hsr` Ethernet payload (`EtherType = 0x892F`) into `.frasm`.
pub(crate) fn dissect_hsr(b: &[u8]) -> Option<ProtocolDissection> {
    if b.len() < 6 {
        return None;
    }
    let path_lsdu = be_u16(b, 0);
    let path_nibble = ((path_lsdu >> 12) & 0x0F) as u8;
    let seq_num = be_u16(b, 2);
    let inner_et = be_u16(b, 4);

    let mut t = String::from("hsr");
    if path_nibble != 0 {
        if (path_nibble & 0x01) == 0 {
            push_if(&mut t, "netid", path_nibble >> 1, 0);
        } else {
            push_if(&mut t, "pathid", path_nibble, 0);
        }
    }
    push_if(&mut t, "seqnum", seq_num, 1);
    push_hex(&mut t, "innerethertype", u64::from(inner_et), 0x88B5, 4);

    let rem = b.get(6..)?.to_vec();
    Some(sd(Protocol::Hsr, t, rem))
}
