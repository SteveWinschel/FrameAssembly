//! JGroups Cluster Messaging Protocol (`jgroups`) reverse decompiler.
//!
//! Standard: JGroups Wire Format Spec (<http://www.jgroups.org/manual5/index.html>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if, sd};

/// Attempts to dissect a `jgroups` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_jgroups(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 24 {
        return None;
    }
    let jgver = c_be_u16(payload, 0)?;
    if !(0x0200..=0x0999).contains(&jgver) {
        return None;
    }
    let flags = *payload.get(2)?;
    let msgcount = c_be_u16(payload, 3)?;
    let hdrid = c_be_u16(payload, 5)?;
    let srcuuid = payload.get(7..23)?;
    let cluster_len = usize::from(*payload.get(23)?);
    let cluster_end = 24usize.checked_add(cluster_len)?;
    let cluster = core::str::from_utf8(payload.get(24..cluster_end)?).ok()?;
    let tail = payload.get(cluster_end..)?;
    let body = if cluster_len == 0 && tail == [0u8] {
        &[][..]
    } else {
        tail
    };

    let mut out = String::from("jgroups");
    push_hex(&mut out, "jgver", u64::from(jgver), 0x0503, 4);
    push_hex(&mut out, "flags", u64::from(flags), 0x02, 2);
    push_if(&mut out, "msgcount", msgcount, 1);
    push_if(&mut out, "hdrid", hdrid, 0);
    push_bytes_if(&mut out, "srcuuid", srcuuid, &[0u8; 16]);
    push_str_if(&mut out, "cluster", cluster, "");
    push_bytes_if(&mut out, "body", body, &[]);
    Some(sd(Protocol::Jgroups, out, Vec::new()))
}
