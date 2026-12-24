//! GE Fanuc Ethernet Global Data (`egd`) reverse decompiler.
//!
//! Standard: GE Fanuc / Emerson EGD Specification (UDP 18246).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::builders::l7::egd::{DEFAULT_DATA, DEFAULT_PRODUCER_IP, DEFAULT_SEC};
use crate::reverse::carriers::{c_le_u16, c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_ip_if, sd};

/// Attempts to dissect a `egd` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_egd(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 32 {
        return None;
    }
    let pdutype = *payload.first()?;
    let version = *payload.get(1)?;
    if version == 0 {
        return None;
    }
    let requestid = c_le_u16(payload, 2)?;
    let pid_octets: [u8; 4] = payload.get(4..8)?.try_into().ok()?;
    let producerid = Ipv4Addr::from(pid_octets);
    let exchangeid = c_le_u32(payload, 8)?;
    let sec = c_le_u32(payload, 12)?;
    let nsec = c_le_u32(payload, 16)?;
    let status = c_le_u32(payload, 20)?;
    let configsig = c_le_u32(payload, 24)?;
    let reserved = c_le_u32(payload, 28)?;
    let data = payload.get(32..).unwrap_or(&[]);

    let mut tokens = String::from("egd");
    push_if(&mut tokens, "pdutype", pdutype, 13);
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "requestid", requestid, 1);
    push_ip_if(
        &mut tokens,
        "producerid",
        producerid,
        Ipv4Addr::from(DEFAULT_PRODUCER_IP),
    );
    push_if(&mut tokens, "exchangeid", exchangeid, 1);
    push_if(&mut tokens, "sec", sec, DEFAULT_SEC);
    push_if(&mut tokens, "nsec", nsec, 0);
    push_if(&mut tokens, "status", status, 1);
    push_if(&mut tokens, "configsig", configsig, 0);
    push_if(&mut tokens, "reserved", reserved, 0);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(sd(Protocol::Egd, tokens, alloc::vec::Vec::new()))
}
