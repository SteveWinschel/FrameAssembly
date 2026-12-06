//! Enhanced Interior Gateway Routing Protocol (RFC 7868) Layer 3 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for RFC 7868 EIGRP
//! (`eigrp`) packets carried directly over IP protocol `88`. It validates the 20-byte version `2`
//! common header, extracts opcodes (`hello`, `update`, `query`, `reply`, `ack`), `asnum`, `seq`,
//! `acknum`, and Parameters TLV `0x0001` fields (`k1`, `holdtime`).

use alloc::format;
use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, be_u16, be_u32, push_if, sd};

/// Decompiles an RFC 7868 `eigrp` IP protocol `88` payload into a [`ProtocolDissection`].
pub(crate) fn dissect_eigrp(b: &[u8]) -> Option<ProtocolDissection> {
    if b.len() < 20 || b[0] != 2 {
        return None;
    }
    let opcode = b[1];
    let seq = be_u32(b, 8);
    let ack = be_u32(b, 12);
    let as_num = u32::from(be_u16(b, 18));

    let msg = match opcode {
        1 => "update",
        3 => "query",
        4 => "reply",
        5 => {
            if ack != 0 {
                "ack"
            } else {
                "hello"
            }
        }
        _ => return None,
    };

    let mut pos = 20usize;
    let mut k1: Option<u8> = None;
    let mut hold_time: Option<u16> = None;
    while pos + 4 <= b.len() {
        let tlv_type = be_u16(b, pos);
        let tlv_len = usize::from(be_u16(b, pos + 2));
        if tlv_len < 4 || pos + tlv_len > b.len() {
            break;
        }
        if tlv_type == 0x0001 && tlv_len >= 12 {
            k1 = Some(*b.get(pos + 4)?);
            hold_time = Some(be_u16(b, pos + 10));
            pos += tlv_len;
            continue;
        }
        break;
    }

    let mut t = String::from("eigrp");
    if msg != "hello" {
        t.push(' ');
        t.push_str(msg);
    }
    push_if(&mut t, "asnum", as_num, 100);
    let default_seq = match msg {
        "update" | "query" | "reply" => 1,
        _ => 0,
    };
    push_if(&mut t, "seq", seq, default_seq);
    let default_ack = if msg == "ack" { 1 } else { 0 };
    push_if(&mut t, "acknum", ack, default_ack);

    if let (Some(k), Some(ht)) = (k1, hold_time) {
        if msg == "ack" {
            t.push_str(&format!(" k1 {k}"));
        } else {
            push_if(&mut t, "k1", k, 1);
        }
        push_if(&mut t, "holdtime", ht, 15);
    }

    let rem = b.get(pos..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Eigrp, t, rem))
}
