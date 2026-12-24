//! MIT Kerberos v4 (`krb4`) reverse decompiler.
//!
//! Standard: RFC 1510 / MIT Kerberos v4.

use crate::ast::Protocol;
use crate::reverse::carriers::push_flag_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;

/// Reads one NUL-terminated UTF-8 string starting at `pos`.
fn read_cstr(data: &[u8], pos: usize) -> Option<(&str, usize)> {
    let tail = data.get(pos..)?;
    let nul = tail.iter().position(|&b| b == 0)?;
    let s = core::str::from_utf8(tail.get(..nul)?).ok()?;
    Some((s, pos + nul + 1))
}

/// Attempts to dissect a `krb4` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_krb4(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 || payload.first() != Some(&4) {
        return None;
    }
    let version = *payload.first()?;
    let raw_type = *payload.get(1)?;
    let le = (raw_type & 0x01) != 0;
    let msgtype = raw_type & !0x01;
    let (name, pos) = read_cstr(payload, 2)?;
    let (instance, pos) = read_cstr(payload, pos)?;
    let (realm, pos) = read_cstr(payload, pos)?;
    let pos = pos.checked_add(4)?;
    let lifetime = *payload.get(pos)?;
    let (sname, pos) = read_cstr(payload, pos + 1)?;
    let (sinstance, pos) = read_cstr(payload, pos)?;

    let mut tokens = String::from("krb4");
    match msgtype {
        2 => {}
        4 => push_flag_if(&mut tokens, "kdcreply", true),
        6 => push_flag_if(&mut tokens, "apreq", true),
        other => push_if(&mut tokens, "msgtype", other, 2),
    }
    push_if(&mut tokens, "version", version, 4);
    push_flag_if(&mut tokens, "littleendian", le);
    push_str_if(&mut tokens, "name", name, "user");
    push_str_if(&mut tokens, "instance", instance, "");
    push_str_if(&mut tokens, "realm", realm, "REALM");
    push_if(&mut tokens, "lifetime", lifetime, 120);
    push_str_if(&mut tokens, "sname", sname, "krbtgt");
    push_str_if(&mut tokens, "sinstance", sinstance, "REALM");
    Some(ProtocolDissection {
        protocol: Protocol::Krb4,
        tokens,
        residual_payload: payload.get(pos..)?.to_vec(),
        explicit_transport: None,
    })
}
