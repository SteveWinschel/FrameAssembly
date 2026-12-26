//! OBEX (Object Exchange) over TCP/IP (`obex`) reverse decompiler.
//!
//! Standard: IrDA / Bluetooth SIG OBEX 1.5 (TCP/UDP 650).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `obex` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_obex(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 3 {
        return None;
    }
    let opcode = *payload.first()?;
    let pktlen = c_be_u16(payload, 1)?;
    let pkt_end = usize::from(pktlen);
    if pkt_end < 3 || payload.len() < pkt_end {
        return None;
    }
    let mut t = String::from("obex");
    push_if(&mut t, "opcode", opcode, 0x80);
    let data = if opcode == 0x80 || opcode == 0x00 {
        if pkt_end < 7 {
            return None;
        }
        let version = *payload.get(3)?;
        let flags = *payload.get(4)?;
        let maxpkt = c_be_u16(payload, 5)?;
        push_if(&mut t, "version", version, 0x10);
        push_if(&mut t, "flags", flags, 0);
        push_if(&mut t, "maxpkt", maxpkt, 1024);
        payload.get(7..pkt_end)?
    } else {
        payload.get(3..pkt_end)?
    };
    push_bytes_if(&mut t, "data", data, &[]);
    Some(sd(Protocol::Obex, t, payload.get(pkt_end..)?.to_vec()))
}
