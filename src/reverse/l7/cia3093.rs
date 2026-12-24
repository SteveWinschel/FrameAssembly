//! CiA 309-3 CANopen ASCII Gateway (`cia3093`) reverse decompiler.
//!
//! Standard: CiA 309-3 v3.0.0 (<https://www.can-cia.org/can-knowledge/cia-309-series/>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::l7::find_subslice;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `cia3093` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cia3093(payload: &[u8]) -> Option<ProtocolDissection> {
    let crlf = find_subslice(payload, b"\r\n")?;
    let line = core::str::from_utf8(payload.get(..crlf)?).ok()?;
    let after_open = line.strip_prefix('[')?;
    let (seq_s, rest) = after_open.split_once("] ")?;
    let seqno = seq_s.parse::<u32>().ok()?;
    let parts: Vec<&str> = rest.split(' ').collect();

    let mut t = String::from("cia3093");
    push_if(&mut t, "seqno", seqno, 1);

    // Detect optional leading netnum before nodeid.
    let (netnum, p) =
        if parts.len() >= 3 && parts[0].parse::<u16>().is_ok() && parts[1].parse::<u8>().is_ok() {
            (parts[0].parse::<u16>().ok()?, &parts[1..])
        } else {
            (0u16, &parts[..])
        };
    if p.len() >= 5 && matches!(p[1], "read" | "write") && p[0].parse::<u8>().is_ok() {
        let nodeid = p[0].parse::<u8>().ok()?;
        let cmd = p[1];
        let idx_s = p[2].strip_prefix("0x").unwrap_or(p[2]);
        let index = u16::from_str_radix(idx_s, 16).ok()?;
        let subindex = p[3].parse::<u8>().ok()?;
        let dt = p[4];
        push_if(&mut t, "netnum", netnum, 0);
        push_if(&mut t, "nodeid", nodeid, 1);
        push_str_if(&mut t, "command", cmd, "read");
        push_if(&mut t, "index", index, 0x1000);
        push_if(&mut t, "subindex", subindex, 0);
        push_str_if(&mut t, "datatype", dt, "u32");
        if cmd == "write" && p.len() >= 6 {
            push_str_if(&mut t, "value", p[5], "");
        }
    } else if p.len() == 2 && p[0].parse::<u8>().is_ok() {
        push_if(&mut t, "netnum", netnum, 0);
        push_if(&mut t, "nodeid", p[0].parse::<u8>().ok()?, 1);
        push_str_if(&mut t, "command", p[1], "read");
    } else {
        push_str_if(&mut t, "response", rest, "");
    }
    Some(sd(
        Protocol::Cia3093,
        t,
        payload.get(crlf + 2..).unwrap_or(&[]).to_vec(),
    ))
}
