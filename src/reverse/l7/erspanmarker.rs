//! Cisco ERSPAN Type III Marker Packet (`erspanmarker`) reverse decompiler.
//!
//! Standard: Cisco ERSPAN3 Marker Packet Header.

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::erspanmarker::HEADER_LEN;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `erspanmarker` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_erspanmarker(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < HEADER_LEN || payload.get(24..HEADER_LEN)?.iter().any(|&b| b != 0) {
        return None;
    }
    let version = *payload.first()?;
    let mtype = *payload.get(1)?;
    let reserved = *payload.get(2)?;
    if version > 0x0F || mtype > 0x0F || reserved != 0 {
        return None;
    }
    let ssid = *payload.get(3)?;
    let granularity = *payload.get(4)?;
    let utcoffset = *payload.get(5)?;
    let ts = payload.get(6..12)?;
    let asicts = u64::from_be_bytes([0, 0, ts[0], ts[1], ts[2], ts[3], ts[4], ts[5]]);
    let utcsec = c_be_u32(payload, 12)?;
    let utcusec = c_be_u32(payload, 16)?;
    let seqno = c_be_u32(payload, 20)?;

    let mut out = String::from("erspanmarker");
    push_if(&mut out, "version", version, 0);
    push_if(&mut out, "mtype", mtype, 0);
    push_if(&mut out, "ssid", ssid, 0);
    push_if(&mut out, "granularity", granularity, 0);
    push_if(&mut out, "utcoffset", utcoffset, 0);
    push_if(&mut out, "asicts", asicts, 0);
    push_if(&mut out, "utcsec", utcsec, 0);
    push_if(&mut out, "utcusec", utcusec, 0);
    push_if(&mut out, "seqno", seqno, 0);
    Some(sd(
        Protocol::Erspanmarker,
        out,
        payload.get(HEADER_LEN..).unwrap_or(&[]).to_vec(),
    ))
}
