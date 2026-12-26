//! RethinkDB V1_0 Wire Protocol (`rethinkdb`) reverse decompiler.
//!
//! Standard: RethinkDB Driver Protocol Spec (<https://rethinkdb.com/docs/writing-drivers/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::rethinkdb::RETHINKDB_V1_MAGIC;
use crate::reverse::carriers::{c_le_u32, c_le_u64};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `rethinkdb` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rethinkdb(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() >= 12 && c_le_u32(payload, 0) == Some(RETHINKDB_V1_MAGIC) {
        let rest = payload.get(4..)?;
        let nul = rest.iter().position(|&b| b == 0)?;
        let json = core::str::from_utf8(rest.get(..nul)?).ok()?;
        let inner = json.strip_prefix("{\"protocol_version\":")?;
        let (ver_s, after_ver) = inner.split_once(",\"authentication_method\":\"")?;
        let protover = ver_s.parse::<u8>().ok()?;
        let (authmethod, after_am) = after_ver.split_once("\",\"authentication\":\"n,,n=")?;
        let user = after_am.strip_suffix(",r=nonce\"}")?;
        let mut t = String::from("rethinkdb");
        push_if(&mut t, "protoversion", protover, 0);
        push_str_if(&mut t, "authmethod", authmethod, "SCRAM-SHA-256");
        push_str_if(&mut t, "user", user, "admin");
        return Some(sd(
            Protocol::Rethinkdb,
            t,
            rest.get(nul.checked_add(1)?..)?.to_vec(),
        ));
    }
    if payload.len() >= 14 {
        let token = c_le_u64(payload, 0)?;
        let qlen = usize::try_from(c_le_u32(payload, 8)?).ok()?;
        let qend = 12usize.checked_add(qlen)?;
        if qlen >= 2 && qend <= payload.len() {
            let qjson = core::str::from_utf8(payload.get(12..qend)?).ok()?;
            if (qjson.starts_with('[') && qjson.ends_with(']'))
                || (qjson.starts_with('{') && qjson.ends_with('}'))
            {
                let mut t = String::from("rethinkdb");
                let _ = core::fmt::Write::write_fmt(&mut t, format_args!(" token {token}"));
                push_str_if(&mut t, "queryjson", qjson, "[1,[1]]");
                return Some(sd(Protocol::Rethinkdb, t, payload.get(qend..)?.to_vec()));
            }
        }
    }
    None
}
