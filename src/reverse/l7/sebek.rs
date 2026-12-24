//! Sebek Honeynet Telemetry Protocol (`sebek`) reverse decompiler.
//!
//! Standard: Honeynet Project Sebek v2/v3 (UDP 1101).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if};

/// Attempts to dissect a `sebek` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sebek(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 56 {
        return None;
    }
    let magic = c_be_u32(payload, 0)?;
    let sbkver = c_be_u16(payload, 4)?;
    if magic != 0xdeca_fbad || !matches!(sbkver, 2 | 3) {
        return None;
    }
    let sbktype = c_be_u16(payload, 6)?;
    let counter = c_be_u32(payload, 8)?;
    let timesec = c_be_u32(payload, 12)?;
    let timeusec = c_be_u32(payload, 16)?;
    let parentpid = c_be_u32(payload, 20)?;
    let pid = c_be_u32(payload, 24)?;
    let uid = c_be_u32(payload, 28)?;
    let fd = c_be_u32(payload, 32)?;
    let inode = c_be_u32(payload, 36)?;
    let comm_raw = payload.get(40..52)?;
    let comm_nul = comm_raw.iter().position(|&b| b == 0).unwrap_or(12);
    let comm = core::str::from_utf8(comm_raw.get(..comm_nul)?).ok()?;
    let dlen = usize::try_from(c_be_u32(payload, 52)?).ok()?;
    let d_end = 56usize.checked_add(dlen)?;
    let data = core::str::from_utf8(payload.get(56..d_end)?).ok()?;

    let mut tokens = String::from("sebek");
    push_hex(&mut tokens, "magic", u64::from(magic), 0xdeca_fbad, 8);
    push_if(&mut tokens, "sbkver", sbkver, 3);
    push_if(&mut tokens, "sbktype", sbktype, 0);
    push_if(&mut tokens, "counter", counter, 1);
    push_if(&mut tokens, "timesec", timesec, 1_700_000_000);
    push_if(&mut tokens, "timeusec", timeusec, 0);
    push_if(&mut tokens, "parentpid", parentpid, 1);
    push_if(&mut tokens, "pid", pid, 100);
    push_if(&mut tokens, "uid", uid, 0);
    push_if(&mut tokens, "fd", fd, 0);
    push_if(&mut tokens, "inode", inode, 1);
    push_str_if(&mut tokens, "comm", comm, "bash");
    push_str_if(&mut tokens, "data", data, "test");

    Some(ProtocolDissection {
        protocol: Protocol::Sebek,
        tokens,
        residual_payload: payload.get(d_end..)?.to_vec(),
        explicit_transport: None,
    })
}
