//! Samba Cluster TDB Protocol (`ctdb`) reverse decompiler.
//!
//! Standard: Samba CTDB Cluster Messaging Protocol (TCP 4379).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `ctdb` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ctdb(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 40 {
        return None;
    }
    let length = usize::try_from(c_le_u32(payload, 0)?).ok()?;
    let magic = c_le_u32(payload, 4)?;
    let version = c_le_u32(payload, 8)?;
    if magic != crate::builders::l7::ctdb::DEFAULT_MAGIC || version != 1 || length < 32 {
        return None;
    }
    let generation = c_le_u32(payload, 12)?;
    let opcode = c_le_u32(payload, 16)?;
    let destnode = c_le_u32(payload, 20)?;
    let srcnode = c_le_u32(payload, 24)?;
    let reqid = c_le_u32(payload, 28)?;
    let immediate = c_le_u32(payload, 32)?;
    let dbid = c_le_u32(payload, 36)?;
    if opcode > 20 || immediate > 1 {
        return None;
    }

    let mut t = String::from("ctdb");
    push_if(&mut t, "generation", generation, 0);
    push_if(&mut t, "opcode", opcode, 0);
    push_if(&mut t, "destnode", destnode, 0);
    push_if(&mut t, "srcnode", srcnode, 0);
    push_if(&mut t, "reqid", reqid, 1);
    push_if(&mut t, "immediate", immediate, 0);
    push_hex(&mut t, "dbid", u64::from(dbid), 0, 8);

    let (body, end) = if length == 44
        && payload.get(40..64) == Some(crate::builders::l7::ctdb::DEFAULT_BODY_TRAILER)
    {
        (&[][..], 64usize)
    } else if length >= 40 && length <= payload.len() {
        (payload.get(40..length)?, length)
    } else {
        return None;
    };
    push_bytes_if(&mut t, "body", body, &[]);
    Some(sd(
        Protocol::Ctdb,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
