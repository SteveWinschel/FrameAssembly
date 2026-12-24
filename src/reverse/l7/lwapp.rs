//! Lightweight Access Point Protocol (`lwapp`) reverse decompiler.
//!
//! Standard: RFC 5412.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_mac_if};
use alloc::string::String;
use alloc::vec::Vec;

/// Attempts to dissect a `lwapp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lwapp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let &[a0, a1, a2, a3, a4, a5] = payload.get(0..6)? else {
        return None;
    };
    let apid = [a0, a1, a2, a3, a4, a5];
    let b6 = *payload.get(6)?;
    let version = b6 >> 6;
    let rid = (b6 >> 3) & 0x07;
    let cbit = (b6 & 0x04) != 0;
    let fragbit = (b6 & 0x02) != 0;
    let lastfrag = (b6 & 0x01) != 0;
    let fragid = *payload.get(7)?;
    let plen = usize::from(c_be_u16(payload, 8)?);
    let end = 10usize.checked_add(plen)?;
    if end > payload.len() || end < 16 {
        return None;
    }
    let msgtype = *payload.get(12)?;
    let seqnum = *payload.get(13)?;
    let elen = usize::from(c_be_u16(payload, 14)?);
    let e_end = 16usize.checked_add(elen)?;
    if e_end > end {
        return None;
    }

    let mut tokens = String::from("lwapp");
    if !cbit {
        push_flag_if(&mut tokens, "dataplane", true);
    }
    push_mac_if(&mut tokens, "apid", apid, [0; 6]);
    push_if(&mut tokens, "version", version, 0);
    push_if(&mut tokens, "rid", rid, 0);
    push_flag_if(&mut tokens, "fragbit", fragbit);
    push_flag_if(&mut tokens, "lastfrag", lastfrag);
    push_if(&mut tokens, "fragid", fragid, 0);
    push_if(&mut tokens, "msgtype", msgtype, 1);
    push_if(&mut tokens, "seqnum", seqnum, 0);
    if elen > 0 {
        push_bytes_if(&mut tokens, "elems", payload.get(16..e_end)?, &[]);
        return Some(ProtocolDissection {
            protocol: Protocol::Lwapp,
            tokens,
            residual_payload: payload.get(e_end..end)?.to_vec(),
            explicit_transport: None,
        });
    }
    let tail = payload.get(16..end)?;
    let residual = if tail == [0x00, 0x00] {
        Vec::new()
    } else {
        tail.to_vec()
    };
    Some(ProtocolDissection {
        protocol: Protocol::Lwapp,
        tokens,
        residual_payload: residual,
        explicit_transport: None,
    })
}
