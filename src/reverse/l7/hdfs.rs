//! Apache Hadoop HDFS RPC (`hdfs`) reverse decompiler.
//!
//! Standard: Apache Hadoop IPC / HDFS NameNode RPC Protocol (TCP 8020).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Reads a 1-byte length-prefixed UTF-8 string starting at `off`.
fn read_lstr(data: &[u8], off: usize) -> Option<(&str, usize)> {
    let len = usize::from(*data.get(off)?);
    let start = off.checked_add(1)?;
    let end = start.checked_add(len)?;
    let text = core::str::from_utf8(data.get(start..end)?).ok()?;
    Some((text, end))
}

/// Attempts to dissect an `hdfs` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hdfs(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 || payload.get(0..4) != Some(b"hrpc") {
        return None;
    }
    let version = *payload.get(4)?;
    let authtype = *payload.get(5)?;
    let mut out = String::from("hdfs");
    push_if(&mut out, "version", version, 4);
    push_if(&mut out, "authtype", authtype, 0);

    if payload.len() >= 25
        && let Some((method, p1)) = read_lstr(payload, 20)
        && let Some((filename, p2)) = read_lstr(payload, p1)
        && let Some((owner, p3)) = read_lstr(payload, p2)
        && let Some((group, p4)) = read_lstr(payload, p3)
        && let Some((hostname, p5)) = read_lstr(payload, p4)
    {
        let seqno = c_be_u32(payload, 6)?;
        let replication = c_be_u16(payload, 10)?;
        let blocksize = c_be_u64(payload, 12)?;
        push_if(&mut out, "seqno", seqno, 0);
        push_if(&mut out, "replication", replication, 0);
        push_if(&mut out, "blocksize", blocksize, 0);
        push_str_if(&mut out, "method", method, "");
        push_str_if(&mut out, "filename", filename, "");
        push_str_if(&mut out, "owner", owner, "");
        push_str_if(&mut out, "group", group, "");
        push_str_if(&mut out, "hostname", hostname, "");
        return Some(sd(
            Protocol::Hdfs,
            out,
            payload.get(p5..).unwrap_or(&[]).to_vec(),
        ));
    }

    if payload.get(6..8) != Some(&[0u8; 2]) {
        return None;
    }
    Some(sd(
        Protocol::Hdfs,
        out,
        payload.get(8..).unwrap_or(&[]).to_vec(),
    ))
}
