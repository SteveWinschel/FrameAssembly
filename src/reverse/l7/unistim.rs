//! Nortel/Avaya UNISTIM IP Phone Protocol (`unistim`) reverse decompiler.
//!
//! Standard: Nortel UNISTIM Protocol (UDP 5000/5001, Wireshark packet-unistim.c).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default UNISTIM RUDP sequence number (`1`).
const DEFAULT_SEQNUM: u32 = 1;
/// Default UNISTIM packet type (`2` = DATA).
const DEFAULT_PKTTYPE: u8 = 2;
/// Default UNISTIM command payload bytes.
const DEFAULT_DATA: &[u8] = &[0u8; 12];

/// Attempts to dissect a `unistim` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_unistim(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 || c_be_u16(payload, 0)? != 0x0000 {
        return None;
    }
    let pkttype = *payload.get(4)?;
    if pkttype > 0x02 {
        return None;
    }
    let seqnum = c_be_u32(payload, 0)?;
    let add = *payload.get(5)?;
    let data = payload.get(6..)?;

    let mut tokens = String::from("unistim");
    push_if(&mut tokens, "seqnum", seqnum, DEFAULT_SEQNUM);
    push_if(&mut tokens, "pkttype", pkttype, DEFAULT_PKTTYPE);
    push_if(&mut tokens, "add", add, 0);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Unistim,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
