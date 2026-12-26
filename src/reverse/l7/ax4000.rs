//! Spirent AX/4000 Test Block (`ax4000`) reverse decompiler.
//!
//! Standard: Spirent AX/4000 Broadband Test Block (UDP/TCP 3357).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect an `ax4000` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ax4000(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let portid = *payload.first()?;
    let chassis = *payload.get(1)?;
    let fill = *payload.get(2)?;
    let index = *payload.get(3)?;
    let timestamp = c_be_u32(payload, 4)?;
    let seqno = c_be_u32(payload, 8)?;
    let crc = c_be_u32(payload, 12)?;

    let mut t = String::from("ax4000");
    push_if(&mut t, "portid", portid, 1);
    push_if(&mut t, "chassis", chassis, 1);
    push_if(&mut t, "fill", fill, 0);
    push_if(&mut t, "index", index, 0);
    push_if(&mut t, "timestamp", timestamp, 0);
    push_if(&mut t, "seqno", seqno, 1);
    push_hex(&mut t, "crc", u64::from(crc), 0, 8);
    Some(sd(
        Protocol::Ax4000,
        t,
        payload.get(16..).unwrap_or(&[]).to_vec(),
    ))
}
