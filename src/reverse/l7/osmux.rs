//! Osmocom Osmux AMR Multiplexing (`osmux`) reverse decompiler.
//!
//! Standard: Osmocom libosmo-netif Osmux Wire Format (UDP 1984).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::builders::l7::osmux::DEFAULT_DATA;
use crate::reverse::carriers::{push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `osmux` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_osmux(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let b0 = *payload.first()?;
    let rtpm = (b0 & 0x80) != 0;
    let ft = (b0 >> 5) & 0x03;
    if ft > 2 {
        return None;
    }
    let ctr = (b0 >> 2) & 0x07;
    let amrf = (b0 & 0x02) != 0;
    let amrq = (b0 & 0x01) != 0;
    let seqnum = *payload.get(1)?;
    let cid = *payload.get(2)?;
    let b3 = *payload.get(3)?;
    let amrcmr = (b3 >> 4) & 0x0F;
    let amrft = b3 & 0x0F;
    let data = payload.get(4..)?;
    let mut t = String::from("osmux");
    push_bool_if(&mut t, "rtpm", rtpm, false);
    push_if(&mut t, "ft", ft, 2);
    push_if(&mut t, "ctr", ctr, 0);
    push_bool_if(&mut t, "amrf", amrf, false);
    push_bool_if(&mut t, "amrq", amrq, false);
    push_if(&mut t, "seqnum", seqnum, 1);
    push_if(&mut t, "cid", cid, 1);
    push_if(&mut t, "amrcmr", amrcmr, 0);
    push_if(&mut t, "amrft", amrft, 0);
    push_bytes_if(&mut t, "data", data, &DEFAULT_DATA);
    Some(sd(Protocol::Osmux, t, Vec::new()))
}
