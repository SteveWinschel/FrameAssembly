//! VITA 49 VITA Radio Transport (VRT) (`vrt`) reverse decompiler.
//!
//! Standard: ANSI/VITA 49.0-2007 Radio Transport Standard (UDP 4991).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default 8-byte zero IF signal sample payload preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0u8; 8];

/// Attempts to dissect a `vrt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_vrt(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload == crate::builders::l7::vrt::DEFAULT_BODY {
        return Some(ProtocolDissection {
            protocol: Protocol::Vrt,
            tokens: String::from("vrt"),
            residual_payload: Vec::new(),
            explicit_transport: None,
        });
    }
    if payload.len() < 4 {
        return None;
    }
    let hdr = c_be_u32(payload, 0)?;
    if (hdr & 0x0200_0000) != 0 {
        return None;
    }
    let pkttype = ((hdr >> 28) & 0x0F) as u8;
    if pkttype > 7 {
        return None;
    }
    let cidflag = (hdr & 0x0800_0000) != 0;
    let tflag = (hdr & 0x0400_0000) != 0;
    let tsmflag = (hdr & 0x0100_0000) != 0;
    let tsi = ((hdr >> 22) & 0x03) as u8;
    let tsf = ((hdr >> 20) & 0x03) as u8;
    let pktcnt = ((hdr >> 16) & 0x0F) as u8;
    let wordlen = (hdr & 0xFFFF) as u16;
    let has_stream_id = matches!(pkttype, 1 | 3 | 4 | 5 | 6 | 7);

    let mut pos = 4usize;
    let streamid = if has_stream_id {
        let sid = c_be_u32(payload, pos)?;
        pos = pos.checked_add(4)?;
        sid
    } else {
        1
    };
    if cidflag {
        let cid = payload.get(pos..pos.checked_add(8)?)?;
        if cid != [0u8; 8] {
            return None;
        }
        pos = pos.checked_add(8)?;
    }
    let tsint = if tsi != 0 {
        let val = c_be_u32(payload, pos)?;
        pos = pos.checked_add(4)?;
        val
    } else {
        0
    };
    if tsf != 0 {
        let frac = payload.get(pos..pos.checked_add(8)?)?;
        if frac != [0u8; 8] {
            return None;
        }
        pos = pos.checked_add(8)?;
    }
    let data_end = if tflag {
        let end = payload.len().checked_sub(4)?;
        if end < pos || payload.get(end..)? != [0u8; 4] {
            return None;
        }
        end
    } else {
        payload.len()
    };
    let data = payload.get(pos..data_end)?;
    let default_wordlen = u16::try_from(payload.len().div_ceil(4)).unwrap_or(u16::MAX);

    let mut tokens = String::from("vrt");
    push_if(&mut tokens, "pkttype", pkttype, 1);
    push_bool_if(&mut tokens, "cidflag", cidflag, false);
    push_bool_if(&mut tokens, "tflag", tflag, false);
    push_bool_if(&mut tokens, "tsmflag", tsmflag, false);
    push_if(&mut tokens, "tsi", tsi, 0);
    push_if(&mut tokens, "tsf", tsf, 0);
    push_if(&mut tokens, "pktcnt", pktcnt, 0);
    push_if(&mut tokens, "wordlen", wordlen, default_wordlen);
    if has_stream_id {
        push_if(&mut tokens, "streamid", streamid, 1);
    }
    if tsi != 0 {
        push_if(&mut tokens, "tsint", tsint, 0);
    }
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Vrt,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
