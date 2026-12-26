//! Ettus USRP Hardware Driver (UHD Control) (`uhd`) reverse decompiler.
//!
//! Standard: Ettus Research USRP UHD UDP Control Protocol (UDP 49152/49153).

use alloc::string::String;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_ip_if};

/// Attempts to dissect a `uhd` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_uhd(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let version = c_le_u32(payload, 0)?;
    let id = c_le_u32(payload, 4)?;
    let seqnum = c_le_u32(payload, 8)?;
    let ip = Ipv4Addr::new(
        *payload.get(12)?,
        *payload.get(13)?,
        *payload.get(14)?,
        *payload.get(15)?,
    );
    let data = payload.get(16..)?;

    let mut tokens = String::from("uhd");
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "id", id, 0);
    push_if(&mut tokens, "seqnum", seqnum, 0);
    push_ip_if(&mut tokens, "ipaddr", ip, Ipv4Addr::UNSPECIFIED);
    push_bytes_if(&mut tokens, "data", data, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Uhd,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
