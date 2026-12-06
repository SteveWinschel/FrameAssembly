//! IEEE 802.1CB FRER Redundancy Tag (`rtag`, EtherType `0xF1C1`) Layer 2 decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for IEEE 802.1CB Frame
//! Replication and Elimination for Reliability Redundancy Tag (`rtag`) frames carried over
//! Ethernet II (`EtherType = 0xF1C1`). It validates the 6-byte R-TAG header, extracts the
//! 16-bit sequence number (`seqnum`) and 16-bit encapsulated `innerethertype`, and preserves any
//! trailing payload bytes while eliding defaults (`seqnum 1`, `innerethertype 0x88b5`).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, be_u16, push_hex, push_if, sd};

/// Decompiles an IEEE 802.1CB `rtag` Ethernet payload (`EtherType = 0xF1C1`) into `.frasm`.
pub(crate) fn dissect_rtag(b: &[u8]) -> Option<ProtocolDissection> {
    if b.len() < 6 {
        return None;
    }
    let seq_num = be_u16(b, 2);
    let inner_et = be_u16(b, 4);

    let mut t = String::from("rtag");
    push_if(&mut t, "seqnum", seq_num, 1);
    push_hex(&mut t, "innerethertype", u64::from(inner_et), 0x88B5, 4);

    let rem = b.get(6..)?.to_vec();
    Some(sd(Protocol::Rtag, t, rem))
}
