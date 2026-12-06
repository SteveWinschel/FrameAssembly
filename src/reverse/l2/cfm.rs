//! IEEE 802.1ag Connectivity Fault Management (CFM) / Y.1731 / G.8032 Layer 2 decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for Layer 2 Ethernet OAM
//! (`cfm`) frames carried on EtherType `0x8902`. It validates the 4-byte CFM Common Header,
//! extracts `mdlevel`, opcodes (`ccm`, `lbm`, `lbr`, `ltm`, `ltr`, `dmm`, `dmr`, `raps`),
//! `mepid`, CCM 48-byte `maid` strings, and `seqnum` while preserving trailing payload after End TLV `0`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, be_u16, be_u32, push_if, push_str_if, sd};

/// Computes the residual byte slice after optional End TLV `0x00` at `4 + first_tlv_off`.
fn residual_after_end_tlv(b: &[u8], min_end: usize, first_tlv_off: usize) -> Vec<u8> {
    let end_off = 4usize.saturating_add(first_tlv_off);
    let cut = if end_off >= min_end && b.get(end_off) == Some(&0) {
        end_off + 1
    } else {
        min_end.min(b.len())
    };
    b.get(cut..).unwrap_or(&[]).to_vec()
}

/// Decompiles an IEEE 802.1ag / ITU-T Y.1731 CFM payload (`EtherType = 0x8902`) into `.frasm`.
pub(crate) fn dissect_cfm(b: &[u8]) -> Option<ProtocolDissection> {
    if b.len() < 4 {
        return None;
    }
    let md_level = (b[0] >> 5) & 0x07;
    let opcode = b[1];
    let first_tlv_off = usize::from(b[3]);

    let mut t = String::from("cfm");
    let rem = match opcode {
        1 => {
            if b.len() < 74 {
                return None;
            }
            let seq = be_u32(b, 4);
            let mep_id = be_u16(b, 8);
            let maid = if b.get(10) == Some(&1) && b.get(11) == Some(&2) {
                let mlen = usize::from(*b.get(12)?).min(45);
                b.get(13..13 + mlen)
                    .and_then(|s| core::str::from_utf8(s).ok())
                    .unwrap_or("MAID1")
            } else {
                "MAID1"
            };
            push_if(&mut t, "mdlevel", md_level, 0);
            push_if(&mut t, "mepid", mep_id, 1);
            push_str_if(&mut t, "maid", maid, "MAID1");
            push_if(&mut t, "seqnum", seq, 1);
            residual_after_end_tlv(b, 74, first_tlv_off)
        }
        2 | 3 => {
            if b.len() < 8 {
                return None;
            }
            t.push_str(if opcode == 2 { " lbr" } else { " lbm" });
            push_if(&mut t, "mdlevel", md_level, 0);
            push_if(&mut t, "seqnum", be_u32(b, 4), 1);
            residual_after_end_tlv(b, 8, first_tlv_off)
        }
        4 => {
            if b.len() < 10 {
                return None;
            }
            t.push_str(" ltr");
            push_if(&mut t, "mdlevel", md_level, 0);
            push_if(&mut t, "seqnum", be_u32(b, 4), 1);
            residual_after_end_tlv(b, 10, first_tlv_off)
        }
        5 => {
            if b.len() < 21 {
                return None;
            }
            t.push_str(" ltm");
            push_if(&mut t, "mdlevel", md_level, 0);
            push_if(&mut t, "seqnum", be_u32(b, 4), 1);
            residual_after_end_tlv(b, 21, first_tlv_off)
        }
        46 | 47 => {
            if b.len() < 36 {
                return None;
            }
            t.push_str(if opcode == 46 { " dmr" } else { " dmm" });
            push_if(&mut t, "mdlevel", md_level, 0);
            push_if(&mut t, "seqnum", be_u32(b, 4), 1);
            residual_after_end_tlv(b, 36, first_tlv_off)
        }
        40 => {
            if b.len() < 36 {
                return None;
            }
            t.push_str(" raps");
            push_if(&mut t, "mdlevel", md_level, 0);
            residual_after_end_tlv(b, 36, first_tlv_off)
        }
        _ => return None,
    };

    Some(sd(Protocol::Cfm, t, rem))
}
