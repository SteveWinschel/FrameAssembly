//! Parallel Redundancy Protocol (`prp`, IEC 62439-3 Chapter 4) Layer 2 decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for IEC 62439-3 Clause 4
//! Parallel Redundancy Protocol (`prp`) Supervision frames carried over Ethernet II (`EtherType
//! = 0x88FB`). It validates the Supervision header and TLV 1 (`20` Duplicate Discard or `21`
//! Duplicate Accept), extracts `seqnum` and `macaddress`, strips the End-of-TLVs marker (`0x00,
//! 0x00`), and preserves any trailing bytes.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, be_u16, mac_at, push_if, push_mac_if, sd};

/// Decompiles an IEC 62439-3 `prp` Supervision Ethernet payload (`EtherType = 0x88FB`) into `.frasm`.
pub(crate) fn dissect_prp(b: &[u8]) -> Option<ProtocolDissection> {
    if b.len() < 14 {
        return None;
    }
    let path_ver = be_u16(b, 0);
    if (path_ver & 0x0FFF) > 1 {
        return None;
    }
    let tlv_type = *b.get(4)?;
    let tlv_len = *b.get(5)?;
    if (tlv_type != 20 && tlv_type != 21) || tlv_len != 6 {
        return None;
    }

    let seq_num = be_u16(b, 2);
    let mac = mac_at(b, 6);

    let mut t = String::from("prp");
    if tlv_type == 21 {
        t.push_str(" duplicateaccept");
    }
    push_if(&mut t, "seqnum", seq_num, 1);
    push_mac_if(&mut t, "macaddress", mac, [0; 6]);

    let rem = if b.get(12..14) == Some(&[0x00, 0x00]) {
        b.get(14..)
    } else {
        b.get(12..)
    }
    .unwrap_or(&[])
    .to_vec();

    Some(sd(Protocol::Prp, t, rem))
}
