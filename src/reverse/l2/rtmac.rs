//! RTnet Real-Time MAC / TDMA (`rtmac`) reverse decompiler.
//!
//! Standard: RTnet RTmac v2 / TDMA Discipline (EtherType `0x9021`).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l2::rtmac::{DEFAULT_DISCIPLINE, DEFAULT_TDMA_VER};
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64, push_bool_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `rtmac` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rtmac(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let discipline = c_be_u16(payload, 0)?;
    let version = *payload.get(2)?;
    let flags = *payload.get(3)?;
    let tunnel = (flags & 0x01) != 0;

    let mut tokens = String::from("rtmac");
    push_hex(
        &mut tokens,
        "discipline",
        u64::from(discipline),
        u64::from(DEFAULT_DISCIPLINE),
        4,
    );
    push_if(&mut tokens, "version", version, 2);
    push_bool_if(&mut tokens, "tunnel", tunnel, false);

    let mut end = 4usize;
    if discipline == DEFAULT_DISCIPLINE && !tunnel && payload.len() >= 8 {
        let tdmaver = c_be_u16(payload, 4)?;
        let msgid = c_be_u16(payload, 6)?;
        push_hex(
            &mut tokens,
            "tdmaver",
            u64::from(tdmaver),
            u64::from(DEFAULT_TDMA_VER),
            4,
        );
        push_hex(&mut tokens, "msgid", u64::from(msgid), 0, 4);
        match msgid {
            0x0000 if payload.len() >= 28 => {
                let cycle = c_be_u32(payload, 8)?;
                let xmitstamp = c_be_u64(payload, 12)?;
                let schedxmit = c_be_u64(payload, 20)?;
                push_if(&mut tokens, "cycle", cycle, 1);
                push_if(&mut tokens, "xmitstamp", xmitstamp, 0);
                push_if(&mut tokens, "schedxmit", schedxmit, 0);
                end = 28;
            }
            0x0010 if payload.len() >= 28 => {
                let xmitstamp = c_be_u64(payload, 8)?;
                let rplcycle = c_be_u32(payload, 16)?;
                let rplslot = c_be_u64(payload, 20)?;
                push_if(&mut tokens, "xmitstamp", xmitstamp, 0);
                push_if(&mut tokens, "rplcycle", rplcycle, 0);
                push_if(&mut tokens, "rplslot", rplslot, 0);
                end = 28;
            }
            0x0011 if payload.len() >= 32 => {
                let reqstamp = c_be_u64(payload, 8)?;
                let rcvstamp = c_be_u64(payload, 16)?;
                let xmitstamp = c_be_u64(payload, 24)?;
                push_if(&mut tokens, "reqstamp", reqstamp, 0);
                push_if(&mut tokens, "rcvstamp", rcvstamp, 0);
                push_if(&mut tokens, "xmitstamp", xmitstamp, 0);
                end = 32;
            }
            _ => {
                end = if payload.len() >= 28 { 28 } else { 8 };
            }
        }
    }

    let residual = payload.get(end..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Rtmac, tokens, residual))
}
