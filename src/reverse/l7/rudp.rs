//! Reliable UDP (RUDP, draft-ietf-sigtran-reliable-udp) (`rudp`) reverse decompiler.
//!
//! Standard: draft-ietf-sigtran-reliable-udp-00 (Cisco/Bova RUDP).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::builders::l7::rudp::DEFAULT_DATA;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `rudp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rudp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    let flags = *payload.first()?;
    let hlen = *payload.get(1)?;
    let hdr_len = usize::from(hlen);
    if hdr_len < 6 || payload.len() < hdr_len {
        return None;
    }
    let seqno = *payload.get(2)?;
    let ackno = *payload.get(3)?;
    let checksum = c_be_u16(payload, 4)?;
    let data = payload.get(hdr_len..)?;
    let mut t = String::from("rudp");
    push_hex(&mut t, "flags", u64::from(flags), 0x80, 2);
    push_if(&mut t, "hlen", hlen, 6);
    push_if(&mut t, "seqno", seqno, 1);
    push_if(&mut t, "ackno", ackno, 0);
    push_hex(&mut t, "checksum", u64::from(checksum), 0, 4);
    push_bytes_if(&mut t, "data", data, &DEFAULT_DATA);
    Some(sd(Protocol::Rudp, t, Vec::new()))
}
