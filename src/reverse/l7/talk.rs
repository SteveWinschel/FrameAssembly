//! BSD Talk v1 Control Protocol (`talk`) reverse decompiler.
//!
//! Standard: BSD 4.2 talkd(8) (<https://man.openbsd.org/talkd.8>).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{ProtocolDissection, push_if, push_ip_if, push_str_if};

/// Reads a NUL-padded ASCII string from a fixed slice.
fn read_slot(slice: &[u8]) -> Option<&str> {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    core::str::from_utf8(slice.get(..end)?).ok()
}

/// Attempts to dissect a `talk` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_talk(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 80 || payload.first() != Some(&0x01) {
        return None;
    }
    let msgtype = *payload.get(1)?;
    let answer = *payload.get(2)?;
    let idnum = c_be_u32(payload, 4)?;
    let ans = Ipv4Addr::new(
        *payload.get(12)?,
        *payload.get(13)?,
        *payload.get(14)?,
        *payload.get(15)?,
    );
    let ctl = Ipv4Addr::new(
        *payload.get(28)?,
        *payload.get(29)?,
        *payload.get(30)?,
        *payload.get(31)?,
    );
    let pid = c_be_u32(payload, 40)?;
    let luser = read_slot(payload.get(44..53)?)?;
    let ruser = read_slot(payload.get(53..64)?)?;
    let rtty = read_slot(payload.get(64..80)?)?;
    let def_ip = Ipv4Addr::new(10, 0, 0, 1);

    let mut tokens = String::from("talk");
    push_if(&mut tokens, "msgtype", msgtype, 0);
    push_if(&mut tokens, "answer", answer, 0);
    push_if(&mut tokens, "idnum", idnum, 0);
    push_ip_if(&mut tokens, "ansaddr", ans, def_ip);
    push_ip_if(&mut tokens, "ctladdr", ctl, def_ip);
    push_if(&mut tokens, "pid", pid, 1000);
    push_str_if(&mut tokens, "luser", luser, "alice");
    push_str_if(&mut tokens, "ruser", ruser, "bob");
    push_str_if(&mut tokens, "rtty", rtty, "pts/0");

    Some(ProtocolDissection {
        protocol: Protocol::Talk,
        tokens,
        residual_payload: payload.get(80..)?.to_vec(),
        explicit_transport: None,
    })
}
