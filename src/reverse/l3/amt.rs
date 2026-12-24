//! Automatic Multicast Tunneling (AMT) (`amt`) reverse decompiler.
//!
//! Standard: RFC 7450.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u32, push_bool_if};
use crate::reverse::{push_if, push_ip_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `amt` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_amt(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let b0 = *payload.first()?;
    let ver = (b0 >> 4) & 0x0F;
    let msgtype = b0 & 0x0F;
    let b1 = *payload.get(1)?;
    let pflag = (b1 & 0x80) != 0;
    let lflag = (b1 & 0x01) != 0;
    let nonce = c_be_u32(payload, 4)?;
    let mut tokens = String::from("amt");
    push_if(&mut tokens, "version", ver, 0);
    push_if(&mut tokens, "msgtype", msgtype, 1);
    push_bool_if(&mut tokens, "pflag", pflag, false);
    push_bool_if(&mut tokens, "lflag", lflag, false);
    push_if(&mut tokens, "nonce", nonce, 1);
    let mut consumed = 8usize;
    if msgtype == 2 && payload.len() >= 12 {
        let rip = Ipv4Addr::new(
            *payload.get(8)?,
            *payload.get(9)?,
            *payload.get(10)?,
            *payload.get(11)?,
        );
        push_ip_if(&mut tokens, "relayip", rip, Ipv4Addr::UNSPECIFIED);
        consumed = 12;
    }
    Some(ProtocolDissection {
        protocol: Protocol::Amt,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
