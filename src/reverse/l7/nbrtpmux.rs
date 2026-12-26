//! 3GPP Nb Interface RTP Multiplex (`nbrtpmux`) reverse decompiler.
//!
//! Standard: 3GPP TS 29.414 (Nb Interface Data Transport / RTP Multiplexing).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::builders::l7::nbrtpmux::DEFAULT_RTP_DATA;
use crate::reverse::carriers::{c_be_u16, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `nbrtpmux` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nbrtpmux(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let dst_field = c_be_u16(payload, 0)?;
    let src_field = c_be_u16(payload, 2)?;
    let compressed = (dst_field & 0x8000) != 0;
    let muxdstport = dst_field & 0x7FFF;
    let rbit = (src_field & 0x8000) != 0;
    let muxsrcport = src_field & 0x7FFF;
    let rtpdata = payload.get(4..)?;
    let mut t = String::from("nbrtpmux");
    push_bool_if(&mut t, "compressed", compressed, false);
    push_if(&mut t, "muxdstport", muxdstport, 4);
    push_bool_if(&mut t, "rbit", rbit, false);
    push_if(&mut t, "muxsrcport", muxsrcport, 1);
    push_bytes_if(&mut t, "rtpdata", rtpdata, &DEFAULT_RTP_DATA);
    Some(sd(Protocol::Nbrtpmux, t, Vec::new()))
}
