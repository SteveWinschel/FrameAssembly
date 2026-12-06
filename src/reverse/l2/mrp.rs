//! Media Redundancy Protocol (`mrp`, IEC 62439-2) Layer 2 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for IEC 62439-2 / PROFINET
//! Media Redundancy Protocol (`mrp`, EtherType `0x88E3`) frames. It validates `MRP_Version = 1`
//! and iterates through MRP TLVs (`MRP_Test` `0x02`, `MRP_TopologyChange` `0x03`, `MRP_LinkDown`
//! `0x04`, `MRP_LinkUp` `0x05`, `MRP_Common` `0x01`, and `MRP_End` `0x00`) to recover `prio`,
//! `sa`, `portrole`, `ringstate`, and `seqid`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, be_u16, mac_at, push_hex, push_if, push_mac_if, sd};

/// Decompiles an IEC 62439-2 `mrp` Ethernet payload (`EtherType = 0x88E3`) into `.frasm`.
pub(crate) fn dissect_mrp(b: &[u8]) -> Option<ProtocolDissection> {
    if b.len() < 4 || be_u16(b, 0) != 1 {
        return None;
    }

    let mut msg_type: Option<u8> = None;
    let mut prio: Option<u16> = None;
    let mut sa: Option<[u8; 6]> = None;
    let mut port_role: Option<u16> = None;
    let mut ring_state: Option<u16> = None;
    let mut seq_id: Option<u16> = None;

    let mut pos = 2usize;
    let mut end_reached = false;
    let mut ext = Vec::new();

    while pos + 2 <= b.len() {
        let tlv_type = *b.get(pos)?;
        let tlv_len = usize::from(*b.get(pos + 1)?);
        let next = pos.checked_add(2)?.checked_add(tlv_len)?;
        if tlv_type == 0 {
            end_reached = true;
            if let Some(rest) = b.get(pos + 2..) {
                ext.extend_from_slice(rest);
            }
            break;
        }
        if next > b.len() {
            break;
        }
        let val = b.get(pos + 2..next)?;
        match tlv_type {
            0x02 if val.len() >= 12 && msg_type.is_none() => {
                msg_type = Some(0x02);
                prio = Some(be_u16(val, 0));
                sa = Some(mac_at(val, 2));
                port_role = Some(be_u16(val, 8));
                ring_state = Some(be_u16(val, 10));
            }
            0x03 if val.len() >= 8 && msg_type.is_none() => {
                msg_type = Some(0x03);
                prio = Some(be_u16(val, 0));
                sa = Some(mac_at(val, 2));
            }
            0x04 | 0x05 if val.len() >= 8 && msg_type.is_none() => {
                msg_type = Some(tlv_type);
                sa = Some(mac_at(val, 0));
                port_role = Some(be_u16(val, 6));
            }
            0x01 if val.len() >= 2 => {
                seq_id = Some(be_u16(val, 0));
            }
            _ => {
                if let Some(raw) = b.get(pos..next) {
                    ext.extend_from_slice(raw);
                }
            }
        }
        pos = next;
    }

    if !end_reached
        && let Some(rest) = b.get(pos..)
    {
        ext.extend_from_slice(rest);
    }

    let primary = msg_type?;
    let mut t = String::from("mrp");
    match primary {
        0x03 => {
            t.push_str(" topologychange");
            if let Some(p) = prio {
                push_hex(&mut t, "prio", u64::from(p), 0x8000, 4);
            }
            if let Some(mac) = sa {
                push_mac_if(&mut t, "sa", mac, [0; 6]);
            }
        }
        0x04 | 0x05 => {
            t.push_str(if primary == 0x04 {
                " linkdown"
            } else {
                " linkup"
            });
            if let Some(mac) = sa {
                push_mac_if(&mut t, "sa", mac, [0; 6]);
            }
            if let Some(role) = port_role {
                push_if(&mut t, "portrole", role, 0);
            }
        }
        _ => {
            if let Some(p) = prio {
                push_hex(&mut t, "prio", u64::from(p), 0x8000, 4);
            }
            if let Some(mac) = sa {
                push_mac_if(&mut t, "sa", mac, [0; 6]);
            }
            if let Some(role) = port_role {
                push_if(&mut t, "portrole", role, 0);
            }
            if let Some(rs) = ring_state {
                push_if(&mut t, "ringstate", rs, 1);
            }
        }
    }
    if let Some(sid) = seq_id {
        push_if(&mut t, "seqid", sid, 1);
    }

    Some(sd(Protocol::Mrp, t, ext))
}
