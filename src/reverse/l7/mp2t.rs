//! MPEG-2 Transport Stream (ISO/IEC 13818-1) (`mp2t`) reverse decompiler.
//!
//! Standard: ISO/IEC 13818-1 (TCP/UDP `12340`, 188-byte TS packet).

use crate::ast::Protocol;
use crate::reverse::carriers::{push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};
use alloc::string::String;

/// Attempts to dissect an `mp2t` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mp2t(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 188 || !payload.len().is_multiple_of(188) || payload.first() != Some(&0x47) {
        return None;
    }
    let sync = *payload.first()?;
    let b1 = *payload.get(1)?;
    let b2 = *payload.get(2)?;
    let b3 = *payload.get(3)?;
    let pid = (u16::from(b1 & 0x1F) << 8) | u16::from(b2);
    let body = payload.get(4..188)?;
    let fill = *body.last().unwrap_or(&0xFF);
    let data_end = body.iter().rposition(|&b| b != fill).map_or(0, |i| i + 1);

    let mut t = String::from("mp2t");
    push_if(&mut t, "syncbyte", sync, 0x47);
    push_bool_if(&mut t, "tei", (b1 & 0x80) != 0, false);
    push_bool_if(&mut t, "pusi", (b1 & 0x40) != 0, false);
    push_bool_if(&mut t, "prio", (b1 & 0x20) != 0, false);
    push_if(&mut t, "pid", pid, 0x1FFF);
    push_if(&mut t, "scrambling", (b3 >> 6) & 0x03, 0);
    push_if(&mut t, "afc", (b3 >> 4) & 0x03, 1);
    push_if(&mut t, "cc", b3 & 0x0F, 0);
    push_if(&mut t, "fillbyte", fill, 0xFF);
    push_bytes_if(&mut t, "data", body.get(..data_end)?, &[]);

    Some(sd(
        Protocol::Mp2t,
        t,
        payload.get(188..).unwrap_or(&[]).to_vec(),
    ))
}
