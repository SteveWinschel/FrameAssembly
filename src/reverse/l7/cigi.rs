//! Common Image Generator Interface v3 (`cigi`) reverse decompiler.
//!
//! Standard: SISO-STD-009 / CIGI v3.3 Simulation Interface (UDP 8004).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_le_u32};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `cigi` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cigi(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let bo = c_be_u16(payload, 6)?;
    let is_be = match bo {
        0x8000 => true,
        0x0080 => false,
        _ => return None,
    };
    let packetid = payload[0];
    let packetsize = payload[1];
    if packetsize < 16 || usize::from(packetsize) > payload.len() {
        return None;
    }
    let version = payload[2];
    let dbnum = payload[3];
    let igmode = payload[4];
    let framecnt = if is_be {
        c_be_u32(payload, 8)?
    } else {
        c_le_u32(payload, 8)?
    };
    let timestamp = if is_be {
        c_be_u32(payload, 12)?
    } else {
        c_le_u32(payload, 12)?
    };
    let lastig = if packetsize >= 24 {
        if is_be {
            c_be_u32(payload, 16)?
        } else {
            c_le_u32(payload, 16)?
        }
    } else {
        0
    };

    let mut t = String::from("cigi");
    push_if(&mut t, "packetid", packetid, 1);
    let expected_sz = if lastig != 0 { 24u8 } else { 16u8 };
    push_if(&mut t, "packetsize", packetsize, expected_sz);
    push_if(&mut t, "version", version, 3);
    push_if(&mut t, "dbnum", dbnum, 0);
    push_if(&mut t, "igmode", igmode, 0);
    push_if(&mut t, "byteorder", bo, 0x8000);
    push_if(&mut t, "framecnt", framecnt, 0);
    push_if(&mut t, "timestamp", timestamp, 0);
    push_if(&mut t, "lastigframe", lastig, 0);
    let end = usize::from(packetsize);
    Some(sd(
        Protocol::Cigi,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
