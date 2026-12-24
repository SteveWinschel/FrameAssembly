//! BitTorrent UDP Tracker Protocol (`bttracker`) reverse decompiler.
//!
//! Standard: BEP 15 BitTorrent UDP Tracker Protocol.

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_ip_if, sd};

/// Attempts to dissect a `bttracker` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_bttracker(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let first8 = c_be_u64(payload, 0)?;
    let action = c_be_u32(payload, 8)?;
    let is_connect_magic = first8 == 0x0000_0417_2710_1980;
    let is_announce = payload.len() == 98 && action == 1;
    if !is_connect_magic && !is_announce {
        return None;
    }
    let txid = c_be_u32(payload, 12)?;
    let mut t = String::from("bttracker");
    let end = if is_announce {
        push_if(&mut t, "action", 1u32, 0);
        push_if(&mut t, "connid", first8, 0);
        push_if(&mut t, "txid", txid, 0x1234_5678);
        let ih = payload.get(16..36)?;
        if ih.iter().any(|&b| b != 0) {
            push_bytes_if(&mut t, "infohash", ih, &[]);
        }
        let pid = payload.get(36..56)?;
        if pid.iter().any(|&b| b != 0) {
            push_bytes_if(&mut t, "peerid", pid, &[]);
        }
        push_if(&mut t, "downloaded", c_be_u64(payload, 56)?, 0);
        push_if(&mut t, "left", c_be_u64(payload, 64)?, 0);
        push_if(&mut t, "uploaded", c_be_u64(payload, 72)?, 0);
        push_if(&mut t, "event", c_be_u32(payload, 80)?, 0);
        let ip = Ipv4Addr::new(payload[84], payload[85], payload[86], payload[87]);
        push_ip_if(&mut t, "peerip", ip, Ipv4Addr::UNSPECIFIED);
        push_if(&mut t, "peerkey", c_be_u32(payload, 88)?, 0);
        push_if(&mut t, "numwant", c_be_u32(payload, 92)? as i32, -1);
        push_if(&mut t, "peerport", c_be_u16(payload, 96)?, 6881);
        98
    } else {
        push_if(&mut t, "action", action, 0);
        push_if(&mut t, "txid", txid, 0x1234_5678);
        16
    };
    Some(sd(
        Protocol::Bttracker,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
