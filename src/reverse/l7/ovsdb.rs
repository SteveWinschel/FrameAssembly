//! Open vSwitch Database Management (OVSDB) (`ovsdb`) reverse decompiler.
//!
//! Standard: RFC 7047 (<https://datatracker.ietf.org/doc/html/rfc7047>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `ovsdb` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ovsdb(payload: &[u8]) -> Option<ProtocolDissection> {
    let text = core::str::from_utf8(payload).ok()?;
    let inner = text.strip_prefix('{')?;
    let end_idx = inner.rfind('}')?;
    let obj = inner.get(..end_idx)?;
    let residual = inner.get(end_idx.checked_add(1)?..)?.as_bytes();
    let (body, id_str) = obj.rsplit_once(",\"id\":")?;
    let rpcid = id_str.parse::<u64>().ok()?;
    let mut t = String::from("ovsdb");
    push_if(&mut t, "rpcid", rpcid, 1);
    if let Some(rest) = body.strip_prefix("\"method\":\"") {
        let (method, after_m) = rest.split_once("\",\"params\":")?;
        push_str_if(&mut t, "method", method, "list_dbs");
        if let Some(db_inner) = after_m
            .strip_prefix("[\"")
            .and_then(|s| s.strip_suffix("\"]"))
            && !db_inner.contains('"')
        {
            push_str_if(&mut t, "dbname", db_inner, "");
        } else {
            push_str_if(&mut t, "params", after_m, "[]");
        }
        return Some(sd(Protocol::Ovsdb, t, residual.to_vec()));
    }
    if let Some(rest) = body.strip_prefix("\"result\":") {
        let (res, err) = rest.split_once(",\"error\":")?;
        if err != "null" {
            push_str_if(&mut t, "error", err, "");
        } else {
            push_str_if(&mut t, "result", res, "");
        }
        return Some(sd(Protocol::Ovsdb, t, residual.to_vec()));
    }
    None
}
