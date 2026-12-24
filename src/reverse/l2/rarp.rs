//! Reverse Address Resolution Protocol (RARP) (`rarp`) reverse decompiler.
//!
//! Standard: RFC 903 (EtherType 0x8035).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if, push_ip_if, push_mac_if};

/// Attempts to dissect a `rarp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rarp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 28 {
        return None;
    }
    let htype = c_be_u16(payload, 0)?;
    let ptype = c_be_u16(payload, 2)?;
    let hlen = *payload.get(4)?;
    let plen = *payload.get(5)?;
    let opcode = c_be_u16(payload, 6)?;
    let smac: [u8; 6] = payload.get(8..14)?.try_into().ok()?;
    let sip_b: [u8; 4] = payload.get(14..18)?.try_into().ok()?;
    let tmac: [u8; 6] = payload.get(18..24)?.try_into().ok()?;
    let tip_b: [u8; 4] = payload.get(24..28)?.try_into().ok()?;
    let sip = Ipv4Addr::from(sip_b);
    let tip = Ipv4Addr::from(tip_b);
    let def_mac = [0x00, 0x00, 0x5E, 0x00, 0x01, 0x02];
    let zero_ip = Ipv4Addr::UNSPECIFIED;
    let mut tokens = String::from("rarp");
    push_if(&mut tokens, "htype", htype, 1);
    push_if(&mut tokens, "ptype", ptype, 0x0800);
    push_if(&mut tokens, "hlen", hlen, 6);
    push_if(&mut tokens, "plen", plen, 4);
    push_if(&mut tokens, "opcode", opcode, 3);
    push_mac_if(&mut tokens, "sendermac", smac, def_mac);
    push_ip_if(&mut tokens, "senderip", sip, zero_ip);
    push_mac_if(&mut tokens, "targetmac", tmac, def_mac);
    push_ip_if(&mut tokens, "targetip", tip, zero_ip);
    let resid_start = if payload.len() >= 46 && payload.get(28..46) == Some(&[0u8; 18]) {
        46usize
    } else {
        28usize
    };
    Some(ProtocolDissection {
        protocol: Protocol::Rarp,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
