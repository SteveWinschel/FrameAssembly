//! BSD New Talk (ntalk) Control Protocol (`ntalk`) reverse decompiler.
//!
//! Standard: BSD 4.3 ntalkd(8) (<https://man.openbsd.org/talkd.8>).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::builders::l7::ntalk::DEFAULT_ADDR;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::l7::is_printable_ascii_str;
use crate::reverse::{ProtocolDissection, push_if, push_ip_if, push_str_if, sd};

/// Extracts a NUL-terminated printable ASCII string from a fixed-width buffer.
fn read_cstr(buf: &[u8]) -> Option<&str> {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    is_printable_ascii_str(buf.get(..end)?)
}

/// Attempts to dissect a `ntalk` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ntalk(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 84 {
        return None;
    }
    let talkver = *payload.first()?;
    if talkver != 1 {
        return None;
    }
    if payload.get(8..10)? != [0x00, 0x02] || payload.get(24..26)? != [0x00, 0x02] {
        return None;
    }
    let msgtype = *payload.get(1)?;
    let answer = *payload.get(2)?;
    let idnum = c_be_u32(payload, 4)?;
    let ans_bytes: [u8; 4] = payload.get(12..16)?.try_into().ok()?;
    let ctl_bytes: [u8; 4] = payload.get(28..32)?.try_into().ok()?;
    let pid = c_be_u32(payload, 40)?;
    let luser = read_cstr(payload.get(44..56)?)?;
    let ruser = read_cstr(payload.get(56..68)?)?;
    let rtty = read_cstr(payload.get(68..84)?)?;
    let mut t = String::from("ntalk");
    push_if(&mut t, "talkver", talkver, 1);
    push_if(&mut t, "msgtype", msgtype, 1);
    push_if(&mut t, "answer", answer, 0);
    push_if(&mut t, "idnum", idnum, 0);
    push_ip_if(&mut t, "ansaddr", Ipv4Addr::from(ans_bytes), DEFAULT_ADDR);
    push_ip_if(&mut t, "ctladdr", Ipv4Addr::from(ctl_bytes), DEFAULT_ADDR);
    push_if(&mut t, "pid", pid, 1000);
    push_str_if(&mut t, "luser", luser, "alice");
    push_str_if(&mut t, "ruser", ruser, "bob");
    push_str_if(&mut t, "rtty", rtty, "pts/0");
    Some(sd(Protocol::Ntalk, t, payload.get(84..)?.to_vec()))
}
