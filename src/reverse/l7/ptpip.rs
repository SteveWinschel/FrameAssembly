//! Picture Transfer Protocol over IP (PTP/IP) (`ptpip`) reverse decompiler.
//!
//! Standard: CIPA DC-005 (TCP `15740`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Default 16-byte initiator GUID (`01` repeated).
const DEFAULT_GUID: &[u8] = &[0x01; 16];

/// Formats a PTP/IP packet type `u32`.
fn pkttype_name(val: u32) -> String {
    match val {
        1 => String::from("initcmdreq"),
        2 => String::from("initcmdack"),
        3 => String::from("initevtreq"),
        4 => String::from("initevtack"),
        5 => String::from("initfail"),
        6 => String::from("cmdreq"),
        7 => String::from("cmdresp"),
        8 => String::from("event"),
        9 => String::from("startdata"),
        10 => String::from("data"),
        12 => String::from("enddata"),
        14 => String::from("proberesp"),
        other => other.to_string(),
    }
}

/// Decodes a NUL-terminated UTF-16LE string starting at `off`.
fn read_utf16le_z(data: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut units = Vec::new();
    while let Some(pair) = data.get(off..off + 2) {
        off += 2;
        let p: [u8; 2] = pair.try_into().ok()?;
        let u = u16::from_le_bytes(p);
        if u == 0 {
            return Some((String::from_utf16(&units).ok()?, off));
        }
        units.push(u);
    }
    None
}

/// Attempts to dissect a `ptpip` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ptpip(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let total_len = usize::try_from(c_le_u32(payload, 0)?).ok()?;
    if total_len < 8 || total_len > payload.len() {
        return None;
    }
    let pkttype = c_le_u32(payload, 4)?;
    let body = payload.get(8..total_len)?;

    let mut t = String::from("ptpip");
    let pn = pkttype_name(pkttype);
    push_str_if(&mut t, "pkttype", &pn, "initcmdreq");

    match pkttype {
        1 if body.len() >= 22 => {
            push_bytes_if(&mut t, "guid", body.get(0..16)?, DEFAULT_GUID);
            let (host, pos) = read_utf16le_z(body, 16)?;
            push_str_if(&mut t, "hostname", &host, "FA");
            if let Some(ver) = c_le_u32(body, pos) {
                push_if(&mut t, "version", ver, 0x0001_0000);
            }
        }
        2 if body.len() >= 26 => {
            push_if(&mut t, "connnum", c_le_u32(body, 0)?, 1);
            push_bytes_if(&mut t, "guid", body.get(4..20)?, DEFAULT_GUID);
            let (host, pos) = read_utf16le_z(body, 20)?;
            push_str_if(&mut t, "hostname", &host, "FA");
            if let Some(ver) = c_le_u32(body, pos) {
                push_if(&mut t, "version", ver, 0x0001_0000);
            }
        }
        3 if body.len() >= 4 => {
            push_if(&mut t, "connnum", c_le_u32(body, 0)?, 1);
        }
        6 if body.len() >= 10 => {
            push_if(&mut t, "dataphase", c_le_u32(body, 0)?, 1);
            push_if(&mut t, "opcode", c_le_u16(body, 4)?, 0x1001);
            push_if(&mut t, "txid", c_le_u32(body, 6)?, 1);
            push_bytes_if(&mut t, "data", body.get(10..)?, &[]);
        }
        7 if body.len() >= 6 => {
            push_if(&mut t, "opcode", c_le_u16(body, 0)?, 0x1001);
            push_if(&mut t, "txid", c_le_u32(body, 2)?, 1);
            push_bytes_if(&mut t, "data", body.get(6..)?, &[]);
        }
        _ if body.len() >= 4 => {
            push_if(&mut t, "sessionid", c_le_u32(body, 0)?, 1);
            push_bytes_if(&mut t, "data", body.get(4..)?, &[]);
        }
        _ => {
            push_bytes_if(&mut t, "data", body, &[]);
        }
    }

    Some(sd(
        Protocol::Ptpip,
        t,
        payload.get(total_len..).unwrap_or(&[]).to_vec(),
    ))
}
