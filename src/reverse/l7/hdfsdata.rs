//! Apache Hadoop HDFS Data Transfer (`hdfsdata`) reverse decompiler.
//!
//! Standard: Apache Hadoop HDFS DataTransferProtocol (TCP 50010).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect an `hdfsdata` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hdfsdata(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 40 {
        return None;
    }
    let version = c_be_u16(payload, 0)?;
    let cmd = *payload.get(2)?;
    if !(1..=28).contains(&version) || !(80..=86).contains(&cmd) {
        return None;
    }
    let blockid = c_be_u64(payload, 3)?;
    let genstamp = c_be_u64(payload, 11)?;
    let startoffset = c_be_u64(payload, 19)?;
    let blocklen = c_be_u64(payload, 27)?;
    let cid_len = usize::from(*payload.get(35)?);
    let cid_end = 36usize.checked_add(cid_len)?;
    let clientid = core::str::from_utf8(payload.get(36..cid_end)?).ok()?;
    let tail = payload.get(cid_end..)?;

    let mut out = String::from("hdfsdata");
    push_if(&mut out, "version", version, 17);
    push_if(&mut out, "cmd", cmd, 81);
    push_if(&mut out, "blockid", blockid, 1);
    push_if(&mut out, "genstamp", genstamp, 1);
    push_if(&mut out, "startoffset", startoffset, 0);
    push_if(&mut out, "blocklen", blocklen, 4);
    push_str_if(&mut out, "clientid", clientid, "cli1");

    let consumed = if tail.len() >= 7 && tail.get(0..4) != Some(&[0u8; 4]) {
        let status = c_be_u16(tail, 0)?;
        let checksumtype = *tail.get(2)?;
        let chunksize = c_be_u32(tail, 3)?;
        if checksumtype > 2 {
            return None;
        }
        push_if(&mut out, "status", status, 0);
        push_if(&mut out, "checksumtype", checksumtype, 0);
        push_if(&mut out, "chunksize", chunksize, 0);
        cid_end.checked_add(7)?
    } else if tail.len() >= 7 && tail.get(0..7) == Some(&[0u8; 7]) && tail.len() == 7 {
        cid_end.checked_add(7)?
    } else if tail.len() >= 4 && tail.get(0..4) == Some(&[0u8; 4]) {
        cid_end.checked_add(4)?
    } else {
        return None;
    };
    Some(sd(
        Protocol::Hdfsdata,
        out,
        payload.get(consumed..).unwrap_or(&[]).to_vec(),
    ))
}
