//! uTorrent Transport Protocol (uTP) (`btutp`) reverse decompiler.
//!
//! Standard: BEP 29 uTorrent Transport Protocol (uTP over UDP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `btutp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_btutp(payload: &[u8]) -> Option<ProtocolDissection> {
    // Disjoint from btdht bencode dict on UDP 6881.
    if payload.len() < 20
        || payload.starts_with(b"d1:")
        || (payload[0] & 0x0F) != 1
        || (payload[0] >> 4) > 4
    {
        return None;
    }
    let utptype = payload[0] >> 4;
    let ext = payload[1];
    let connid = c_be_u16(payload, 2)?;
    let tsus = c_be_u32(payload, 4)?;
    let tsdiffus = c_be_u32(payload, 8)?;
    let wndsize = c_be_u32(payload, 12)?;
    let seqnr = c_be_u16(payload, 16)?;
    let acknr = c_be_u16(payload, 18)?;
    let body = payload.get(20..)?;

    let mut t = String::from("btutp");
    push_if(&mut t, "utptype", utptype, 4);
    push_if(&mut t, "ext", ext, 0);
    push_if(&mut t, "connid", connid, 1234);
    push_if(&mut t, "tsus", tsus, 1000);
    push_if(&mut t, "tsdiffus", tsdiffus, 0);
    push_if(&mut t, "wndsize", wndsize, 65_536);
    push_if(&mut t, "seqnr", seqnr, 1);
    push_if(&mut t, "acknr", acknr, 0);
    push_bytes_if(&mut t, "body", body, &[]);
    Some(sd(Protocol::Btutp, t, alloc::vec::Vec::new()))
}
