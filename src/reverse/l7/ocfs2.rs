//! Oracle Cluster File System 2 (O2NET) (`ocfs2`) reverse decompiler.
//!
//! Standard: Linux kernel fs/ocfs2/cluster/tcp_internal.h (O2NET TCP 7777).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `ocfs2` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ocfs2(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 24 {
        return None;
    }
    let magic = c_be_u16(payload, 0)?;
    if !matches!(magic, 0xFA55 | 0xFA57 | 0xFA58) {
        return None;
    }
    let datalen = c_be_u16(payload, 2)?;
    let msgtype = c_be_u16(payload, 4)?;
    let pad = c_be_u16(payload, 6)?;
    let sysstatus = c_be_u32(payload, 8)?;
    let status = c_be_u32(payload, 12)?;
    let key = c_be_u32(payload, 16)?;
    let msgnum = c_be_u32(payload, 20)?;
    let mut t = String::from("ocfs2");
    push_hex(&mut t, "magic", u64::from(magic), 0xFA55, 4);
    push_if(&mut t, "msgtype", msgtype, 1);
    push_if(&mut t, "pad", pad, 0);
    push_if(&mut t, "sysstatus", sysstatus, 0);
    push_if(&mut t, "status", status, 0);
    push_if(&mut t, "key", key, 0);
    push_if(&mut t, "msgnum", msgnum, 0);
    let end = if datalen == 0 && payload.get(24..32) == Some(&[0u8; 8]) {
        32usize
    } else {
        let data_end = 24usize.checked_add(usize::from(datalen))?;
        let data = payload.get(24..data_end)?;
        push_bytes_if(&mut t, "data", data, &[]);
        data_end
    };
    Some(sd(Protocol::Ocfs2, t, payload.get(end..)?.to_vec()))
}
