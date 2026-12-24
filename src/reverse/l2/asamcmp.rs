//! ASAM Capture Module Protocol (CMP) (`asamcmp`) reverse decompiler.
//!
//! Standard: ASAM CMP v1.0 (`EtherType = 0x99FE`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};

/// Formats an ASAM CMP message type byte to its canonical keyword or decimal fallback.
fn msgtype_name(val: u8) -> String {
    match val {
        1 => String::from("data"),
        2 => String::from("control"),
        3 => String::from("status"),
        4 => String::from("reserved"),
        other => other.to_string(),
    }
}

/// Formats an ASAM CMP payload type byte to its canonical keyword or decimal fallback.
fn payload_type_name(val: u8) -> String {
    match val {
        0 => String::from("can"),
        1 => String::from("canfd"),
        2 => String::from("lin"),
        3 => String::from("flexray"),
        4 => String::from("ethernet"),
        5 => String::from("analog"),
        6 => String::from("uart"),
        other => other.to_string(),
    }
}

/// Attempts to dissect an `asamcmp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_asamcmp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8
        || payload.first() != Some(&0x01)
        || payload.get(1) != Some(&0x00)
        || !matches!(payload.get(4), Some(0x01..=0x04))
    {
        return None;
    }

    let def = crate::builders::l2::asamcmp::DEFAULT_BODY;
    if payload.len() >= def.len() && payload.get(..def.len()) == Some(def) {
        return Some(sd(
            Protocol::Asamcmp,
            String::from("asamcmp"),
            payload.get(def.len()..)?.to_vec(),
        ));
    }

    let version = *payload.first()?;
    let deviceid = c_be_u16(payload, 2)?;
    let msgtype = *payload.get(4)?;
    let streamid = *payload.get(5)?;
    let seqno = c_be_u16(payload, 6)?;

    let mut t = String::from("asamcmp");
    push_if(&mut t, "version", version, 1);
    push_if(&mut t, "deviceid", deviceid, 1);
    let mt = msgtype_name(msgtype);
    push_str_if(&mut t, "msgtype", &mt, "data");
    push_if(&mut t, "streamid", streamid, 1);
    push_if(&mut t, "seqno", seqno, 1);

    let mut end = 8usize;
    if payload.len() >= 40 {
        let timestamp = c_be_u64(payload, 8)?;
        let interfaceid = c_be_u32(payload, 16)?;
        let vendorid = c_be_u16(payload, 20)?;
        let flags = c_be_u16(payload, 22)?;
        let mpt = *payload.get(24)?;
        let data_len = usize::from(c_be_u16(payload, 25)?);
        let data_end = 40usize.checked_add(data_len)?;
        let data = payload.get(40..data_end.min(payload.len()))?;
        push_if(&mut t, "interfaceid", interfaceid, 1);
        push_if(&mut t, "timestamp", timestamp, 0);
        let pt = payload_type_name(mpt);
        push_str_if(&mut t, "msgpayloadtype", &pt, "can");
        push_if(&mut t, "vendorid", vendorid, 0);
        push_if(&mut t, "flags", flags, 0);
        push_bytes_if(&mut t, "data", data, &[]);
        end = data_end.min(payload.len());
    }

    Some(sd(
        Protocol::Asamcmp,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
