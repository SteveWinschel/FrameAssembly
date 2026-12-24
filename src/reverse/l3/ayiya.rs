//! AYIYA (Anything in Anything IPv6 Tunneling) (`ayiya`) reverse decompiler.
//!
//! Standard: draft-massar-v6ops-ayiya-02 (UDP 5072).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{push_if, push_ip_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `ayiya` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ayiya(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let b0 = *payload.first()?;
    let b1 = *payload.get(1)?;
    let b2 = *payload.get(2)?;
    let idlen = (b0 >> 4) & 0x0F;
    let idtype = b0 & 0x0F;
    let siglen = (b1 >> 4) & 0x0F;
    let hashtype = b1 & 0x0F;
    let authtype = (b2 >> 4) & 0x0F;
    let opcode = b2 & 0x0F;
    let nexthdr = *payload.get(3)?;
    let epoch = c_be_u32(payload, 4)?;
    let identity = Ipv4Addr::new(
        *payload.get(8)?,
        *payload.get(9)?,
        *payload.get(10)?,
        *payload.get(11)?,
    );
    let consumed = 12usize
        .checked_add(usize::from(siglen).checked_mul(4)?)?
        .min(payload.len());
    let mut tokens = String::from("ayiya");
    push_if(&mut tokens, "idlen", idlen, 2);
    push_if(&mut tokens, "idtype", idtype, 1);
    push_if(&mut tokens, "siglen", siglen, 0);
    push_if(&mut tokens, "hashtype", hashtype, 0);
    push_if(&mut tokens, "authtype", authtype, 0);
    push_if(&mut tokens, "opcode", opcode, 1);
    push_if(&mut tokens, "nexthdr", nexthdr, 59);
    push_if(&mut tokens, "epoch", epoch, 0);
    push_ip_if(
        &mut tokens,
        "identity",
        identity,
        Ipv4Addr::new(10, 0, 0, 1),
    );
    Some(ProtocolDissection {
        protocol: Protocol::Ayiya,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
