//! Pathway Connectivity Pathport DMX-over-Ethernet (`pathport`) reverse decompiler.
//!
//! Standard: Pathway Connectivity Pathport protocol (Wireshark packet-pathport.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `pathport` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pathport(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20 {
        return None;
    }
    let prot = c_be_u16(payload, 0)?;
    if prot != 0xED01 {
        return None;
    }
    let resv = *payload.get(2)?;
    let version = *payload.get(3)?;
    let seqnum = c_be_u32(payload, 4)?;
    let srcid = c_be_u32(payload, 8)?;
    let dstid = c_be_u32(payload, 12)?;
    let pdu = c_be_u16(payload, 16)?;
    let pdu_len = c_be_u16(payload, 18)?;
    let mut t = String::from("pathport");
    push_hex(&mut t, "prot", u64::from(prot), 0xED01, 4);
    push_if(&mut t, "resv", resv, 0);
    push_if(&mut t, "version", version, 1);
    push_if(&mut t, "seqnum", seqnum, 0);
    push_if(&mut t, "srcid", srcid, 1);
    push_if(&mut t, "dstid", dstid, 2);
    push_if(&mut t, "pdu", pdu, 0);
    let end = if pdu_len == 0 && payload.get(20..28) == Some(&[0u8; 8]) {
        28usize
    } else {
        let data_end = 20usize.checked_add(usize::from(pdu_len))?;
        let data = payload.get(20..data_end)?;
        push_bytes_if(&mut t, "data", data, &[]);
        data_end
    };
    Some(sd(Protocol::Pathport, t, payload.get(end..)?.to_vec()))
}
