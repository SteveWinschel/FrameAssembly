//! MMDVM Homebrew DMR Protocol (`dmrd`) reverse decompiler.
//!
//! Standard: MMDVM Homebrew Repeater Protocol (<https://github.com/g4klx/MMDVMHost>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `dmrd` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dmrd(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 55 || payload.get(0..4) != Some(b"DMRD") {
        return None;
    }
    let srcid = u32::from_be_bytes([0, payload[5], payload[6], payload[7]]);
    let dstid = u32::from_be_bytes([0, payload[8], payload[9], payload[10]]);
    let mut t = String::from("dmrd");
    push_if(&mut t, "seqno", payload[4], 1);
    push_if(&mut t, "srcid", srcid, 0x123456);
    push_if(&mut t, "dstid", dstid, 91);
    push_if(&mut t, "rptrid", c_be_u32(payload, 11)?, 123_456);
    push_if(&mut t, "bits", payload[15], 0);
    push_if(&mut t, "streamid", c_be_u32(payload, 16)?, 0xABCD_EF01);
    push_if(&mut t, "ber", payload[53], 0);
    push_if(&mut t, "rssi", payload[54], 80);
    Some(sd(
        Protocol::Dmrd,
        t,
        payload.get(55..).unwrap_or(&[]).to_vec(),
    ))
}
