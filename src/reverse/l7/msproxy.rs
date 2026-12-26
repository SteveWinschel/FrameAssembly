//! Microsoft Proxy Protocol (`msproxy`) reverse decompiler.
//!
//! Standard: Microsoft WinSock Proxy Control Protocol (UDP 1745).

use alloc::string::String;
use core::fmt::Write as _;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_le_u16, c_le_u32};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `msproxy` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_msproxy(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 44
        || *payload.get(15)? != 0
        || payload.get(18..20)? != [0x00, 0x00]
        || payload.get(28..44)? != [0u8; 16]
    {
        return None;
    }
    let clientid = c_le_u32(payload, 0)?;
    let version = c_le_u32(payload, 4)?;
    let serverid = c_le_u32(payload, 8)?;
    let serverack = *payload.get(12)?;
    let clientack = *payload.get(13)?;
    let seqnum = *payload.get(14)?;
    let command = c_le_u16(payload, 16)?;
    let ip_bytes: [u8; 4] = payload.get(20..24)?.try_into().ok()?;
    let serveraddr = Ipv4Addr::from(ip_bytes);
    let serverport = c_be_u16(payload, 24)?;
    let bindport = c_be_u16(payload, 26)?;
    let mut t = String::from("msproxy");
    push_if(&mut t, "clientid", clientid, 1);
    push_if(&mut t, "version", version, 0);
    push_if(&mut t, "serverid", serverid, 0);
    push_if(&mut t, "serverack", serverack, 0);
    push_if(&mut t, "clientack", clientack, 0);
    push_if(&mut t, "seqnum", seqnum, 0);
    push_if(&mut t, "command", command, 0);
    if serveraddr != Ipv4Addr::UNSPECIFIED {
        let mut s = String::new();
        let _ = write!(s, "{serveraddr}");
        push_str_if(&mut t, "serveraddr", &s, "0.0.0.0");
    }
    push_if(&mut t, "serverport", serverport, 0);
    push_if(&mut t, "bindport", bindport, 0);
    Some(sd(Protocol::Msproxy, t, payload.get(44..)?.to_vec()))
}
