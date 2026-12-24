//! Nortel / Avaya Discovery Protocol (SONMP) (`sonmp`) reverse decompiler.
//!
//! Standard: Nortel SONMP / Bay Networks NDP (SNAP 00:00:81 PID 0x01A2).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::{push_if, push_ip_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `sonmp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sonmp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 22
        || payload.get(..8) != Some(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x81, 0x01, 0xA2])
    {
        return None;
    }
    let ip = Ipv4Addr::new(
        *payload.get(8)?,
        *payload.get(9)?,
        *payload.get(10)?,
        *payload.get(11)?,
    );
    let seg = (u32::from(*payload.get(12)?) << 16)
        | (u32::from(*payload.get(13)?) << 8)
        | u32::from(*payload.get(14)?);
    let chassis = *payload.get(15)?;
    let backplane = *payload.get(16)?;
    let state = *payload.get(17)?;
    let numlinks = *payload.get(18)?;
    let slot = *payload.get(19)?;
    let port = *payload.get(20)?;
    let mut tokens = String::from("sonmp");
    push_ip_if(&mut tokens, "ipaddr", ip, Ipv4Addr::UNSPECIFIED);
    push_if(&mut tokens, "segmentid", seg, 0);
    push_if(&mut tokens, "chassis", chassis, 1);
    push_if(&mut tokens, "backplane", backplane, 1);
    push_if(&mut tokens, "state", state, 1);
    push_if(&mut tokens, "numlinks", numlinks, 1);
    push_if(&mut tokens, "slot", slot, 0);
    push_if(&mut tokens, "port", port, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Sonmp,
        tokens,
        residual_payload: payload.get(22..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
