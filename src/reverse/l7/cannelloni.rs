//! Cannelloni CAN-over-UDP (`cannelloni`) reverse decompiler.
//!
//! Standard: Cannelloni Open Spec (<https://github.com/mguentner/cannelloni>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Default classic CAN frame data bytes.
const DEFAULT_CAN_DATA: &[u8] = &[0xDE, 0xAD, 0xBE, 0xEF];

/// Attempts to dissect a `cannelloni` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cannelloni(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 5 || payload[0] != 0x02 || payload[1] > 0x02 {
        return None;
    }
    let canver = payload[0];
    let opcode = payload[1];
    let seqno = payload[2];
    let count = c_be_u16(payload, 3)?;

    let mut t = String::from("cannelloni");
    push_if(&mut t, "canver", canver, 2);
    push_if(&mut t, "opcode", opcode, 0);
    push_if(&mut t, "seqno", seqno, 1);
    push_if(&mut t, "count", count, 1);

    let end = if count > 0 && payload.len() >= 10 {
        let canid = c_be_u32(payload, 5)?;
        let raw_len = payload[9];
        let (canlen, canflags, data_off) = if (raw_len & 0x80) != 0 {
            (raw_len & 0x7F, *payload.get(10)?, 11usize)
        } else {
            (raw_len, 0u8, 10usize)
        };
        let data_end = data_off.checked_add(usize::from(canlen))?;
        let candata = payload.get(data_off..data_end)?;
        push_if(&mut t, "canid", canid, 0x0123);
        push_if(&mut t, "canflags", canflags, 0);
        if candata != DEFAULT_CAN_DATA {
            push_if(&mut t, "canlen", canlen, 4);
            push_bytes_if(&mut t, "candata", candata, DEFAULT_CAN_DATA);
        }
        data_end
    } else {
        5
    };
    Some(sd(
        Protocol::Cannelloni,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
