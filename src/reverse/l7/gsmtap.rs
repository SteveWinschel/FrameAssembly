//! GSM Radiotap UDP Encapsulation (`gsmtap`) reverse decompiler.
//!
//! Standard: Osmocom GSMTAP v2.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;
use alloc::vec::Vec;

/// Attempts to dissect a `gsmtap` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gsmtap(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let version = *payload.first()?;
    if version != 2 && version != 3 {
        return None;
    }
    let hdrlen = *payload.get(1)?;
    if hdrlen < 4 {
        return None;
    }
    let hbytes = usize::from(hdrlen) * 4;
    if payload.len() < hbytes {
        return None;
    }
    let taptype = *payload.get(2)?;
    let timeslot = *payload.get(3)?;
    let raw_arfcn = c_be_u16(payload, 4)?;
    let uplink = (raw_arfcn & 0x4000) != 0;
    let arfcn = raw_arfcn & !0x4000;
    let signaldbm = *payload.get(6)? as i8;
    let snr = *payload.get(7)? as i8;
    let framenum = c_be_u32(payload, 8)?;
    let subtype = *payload.get(12)?;
    let antenna = *payload.get(13)?;
    let subslot = *payload.get(14)?;

    let mut tokens = String::from("gsmtap");
    push_if(&mut tokens, "version", version, 2);
    push_if(&mut tokens, "hdrlen", hdrlen, 4);
    push_if(&mut tokens, "taptype", taptype, 1);
    push_if(&mut tokens, "timeslot", timeslot, 0);
    push_if(&mut tokens, "arfcn", arfcn, 1);
    push_flag_if(&mut tokens, "uplink", uplink);
    push_if(&mut tokens, "signaldbm", signaldbm, -70);
    push_if(&mut tokens, "snr", snr, 20);
    push_if(&mut tokens, "framenum", framenum, 100);
    push_if(&mut tokens, "subtype", subtype, 1);
    push_if(&mut tokens, "antenna", antenna, 0);
    push_if(&mut tokens, "subslot", subslot, 0);

    let tail = payload.get(hbytes..)?;
    let residual = if tail.len() == 22 && tail.iter().all(|&b| b == 0) {
        Vec::new()
    } else {
        tail.to_vec()
    };
    Some(ProtocolDissection {
        protocol: Protocol::Gsmtap,
        tokens,
        residual_payload: residual,
        explicit_transport: None,
    })
}
