//! Technica Engineering Capture Module Protocol (TECMP) (`tecmp`) reverse decompiler.
//!
//! Standard: Technica Engineering TECMP v1.7+ (`EtherType = 0x99FE`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64};
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower, push_if, push_str_if, sd};
use alloc::string::{String, ToString};
use core::fmt::Write as _;

/// Default captured CAN payload bytes (`11223344`).
const DEFAULT_DATA: &[u8] = &[0x11, 0x22, 0x33, 0x44];

/// Formats a TECMP message type byte to its canonical keyword or decimal fallback.
fn msgtype_name(val: u8) -> String {
    match val {
        0x00 => String::from("ctrl"),
        0x01 => String::from("statuscm"),
        0x02 => String::from("statusbus"),
        0x03 => String::from("logstream"),
        0x04 => String::from("config"),
        0x0A => String::from("replay"),
        other => other.to_string(),
    }
}

/// Formats a TECMP data type `u16` to its canonical keyword or decimal fallback.
fn datatype_name(val: u16) -> String {
    match val {
        0x0002 => String::from("can"),
        0x0003 => String::from("canfd"),
        0x0004 => String::from("lin"),
        0x0008 => String::from("flexray"),
        0x0080 => String::from("eth"),
        0x0100 => String::from("analog"),
        0x0200 => String::from("uart"),
        0x0400 => String::from("i2c"),
        0x0800 => String::from("spi"),
        other => other.to_string(),
    }
}

/// Attempts to dissect a `tecmp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tecmp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 || payload.get(4) != Some(&0x03) {
        return None;
    }

    let deviceid = c_be_u16(payload, 0)?;
    let counter = c_be_u16(payload, 2)?;
    let version = *payload.get(4)?;
    let msgtype = *payload.get(5)?;
    let datatype = c_be_u16(payload, 6)?;
    let devflags = c_be_u16(payload, 10)?;

    let mut t = String::from("tecmp");
    push_if(&mut t, "deviceid", deviceid, 1);
    push_if(&mut t, "counter", counter, 1);
    push_if(&mut t, "version", version, 3);
    let mt = msgtype_name(msgtype);
    push_str_if(&mut t, "msgtype", &mt, "logstream");
    let dt = datatype_name(datatype);
    push_str_if(&mut t, "datatype", &dt, "can");
    push_if(&mut t, "devflags", devflags, 1);

    let mut end = 12usize;
    if payload.len() >= 33 {
        let interfaceid = c_be_u32(payload, 12)?;
        let timestamp = c_be_u64(payload, 16)?;
        let entry_len = usize::from(c_be_u16(payload, 24)?);
        let dataflags = c_be_u16(payload, 26)?;
        let canid = c_be_u32(payload, 28)?;
        let data_len = usize::from(*payload.get(32)?);
        if entry_len == 5usize.saturating_add(data_len)
            && payload.len() >= 33usize.saturating_add(data_len)
        {
            let data = payload.get(33..33 + data_len)?;
            push_if(&mut t, "interfaceid", interfaceid, 1);
            push_if(&mut t, "timestamp", timestamp, 1_700_000_000_000_000_000);
            push_if(&mut t, "dataflags", dataflags, 0);
            push_if(&mut t, "canid", canid, 291);
            if data != DEFAULT_DATA {
                let _ = write!(t, " data \"{}\"", bytes_to_hex_lower(data));
            }
            end = 33 + data_len;
        } else {
            push_if(&mut t, "interfaceid", interfaceid, 1);
            push_if(&mut t, "timestamp", timestamp, 1_700_000_000_000_000_000);
            push_if(&mut t, "dataflags", dataflags, 0);
            push_if(&mut t, "canid", canid, 291);
            end = 33;
        }
    }

    Some(sd(
        Protocol::Tecmp,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
