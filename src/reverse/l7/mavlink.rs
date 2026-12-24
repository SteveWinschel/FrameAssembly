//! MAVLink v2 (`mavlink`) reverse decompiler.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_le_u16;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Dissects MAVLink v2 (`0xFD`) frames with valid X.25/MCRF4XX CRC-16.
pub(crate) fn dissect_mavlink(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 21 || payload[0] != 0xFD || payload[1] != 9 {
        return None;
    }
    let incompat = payload[2];
    let compat = payload[3];
    let seq = payload[4];
    let sysid = payload[5];
    let compid = payload[6];
    let msgid =
        u32::from(payload[7]) | (u32::from(payload[8]) << 8) | (u32::from(payload[9]) << 16);
    let crc_extra = if msgid == 0 { 50 } else { 0 };
    let expected = crate::builders::l7::mavlink::mavlink_v2_crc(&payload[1..19], crc_extra);
    if c_le_u16(payload, 19)? != expected {
        return None;
    }
    let mavtype = payload[14];
    let autopilot = payload[15];
    let mut t = String::from("mavlink");
    push_if(&mut t, "seq", seq, 0);
    push_if(&mut t, "sysid", sysid, 1);
    push_if(&mut t, "compid", compid, 1);
    push_if(&mut t, "msgid", msgid, 0);
    push_if(&mut t, "incompat", incompat, 0);
    push_if(&mut t, "compat", compat, 0);
    push_if(&mut t, "mavtype", mavtype, 2);
    push_if(&mut t, "autopilot", autopilot, 3);
    Some(sd(Protocol::Mavlink, t, payload[21..].to_vec()))
}
