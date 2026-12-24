//! openSAFETY over UDP (`opensafetyudp`) reverse decompiler.
//!
//! Standard: IEC 61784-3 / EPSG DS 309 (openSAFETY over UDP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::opensafetyudp::crc8_opensafety;
use crate::reverse::carriers::{c_le_u16, c_le_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect an `opensafetyudp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_opensafetyudp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let inner_len = usize::from(c_le_u16(payload, 10)?);
    let total_len = 12usize.checked_add(inner_len)?;
    if total_len > payload.len() {
        return None;
    }

    let version = *payload.first()?;
    let flags = *payload.get(1)?;
    let cyclic = (flags & 0x01) != 0;
    let counter = c_le_u16(payload, 2)?;
    let sender = c_le_u32(payload, 4)?;
    let datapoint = c_le_u16(payload, 8)?;

    let mut tokens = String::from("opensafetyudp");
    push_if(&mut tokens, "version", version, 0);
    push_bool_if(&mut tokens, "cyclic", cyclic, true);
    push_if(&mut tokens, "counter", counter, 1);
    push_if(&mut tokens, "sender", sender, 1);
    push_if(&mut tokens, "datapoint", datapoint, 1);

    if inner_len >= 14 {
        let inner = payload.get(12..total_len)?;
        let crc_pos = inner.len().checked_sub(1)?;
        if crc8_opensafety(inner.get(..crc_pos)?) == *inner.get(crc_pos)? {
            let saddr_lo = u16::from(*inner.first()?);
            let type_hi = *inner.get(1)?;
            let saddr = saddr_lo | (u16::from(type_hi & 0x03) << 8);
            let msgtype = type_hi >> 2;
            let dlen = usize::from(*inner.get(2)?);
            let ct = c_le_u16(inner, 3)?;
            let domain = c_le_u16(inner, 5)? & 0x03ff;
            let udid = inner.get(7..13)?;
            let data_end = 13usize.checked_add(dlen)?;
            if data_end == crc_pos {
                let safetydata = inner.get(13..data_end)?;
                push_if(&mut tokens, "saddr", saddr, 1);
                push_if(&mut tokens, "domain", domain, 1);
                push_hex(&mut tokens, "msgtype", u64::from(msgtype), 0x30, 2);
                push_if(&mut tokens, "ct", ct, 0);
                push_bytes_if(&mut tokens, "udid", udid, &[0u8; 6]);
                push_bytes_if(&mut tokens, "safetydata", safetydata, &[]);
            }
        }
    }

    let residual = payload.get(total_len..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Opensafetyudp, tokens, residual))
}
