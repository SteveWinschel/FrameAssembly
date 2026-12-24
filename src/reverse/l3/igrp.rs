//! Cisco Interior Gateway Routing Protocol (IGRP) (`igrp`) reverse decompiler.
//!
//! Standard: Cisco IGRP Specification (IANA IP Proto 9).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{push_hex, push_if, push_ip_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `igrp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_igrp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let b0 = *payload.first()?;
    let ver = (b0 >> 4) & 0x0F;
    let opcode = b0 & 0x0F;
    let edition = *payload.get(1)?;
    let asn = c_be_u16(payload, 2)?;
    let interior = c_be_u16(payload, 4)?;
    let system = c_be_u16(payload, 6)?;
    let exterior = c_be_u16(payload, 8)?;
    let wire_csum = c_be_u16(payload, 10)?;
    let mut tokens = String::from("igrp");
    push_if(&mut tokens, "version", ver, 1);
    push_if(&mut tokens, "opcode", opcode, 1);
    push_if(&mut tokens, "edition", edition, 0);
    push_if(&mut tokens, "asn", asn, 100);
    let consumed = if interior >= 1 && payload.len() >= 26 {
        let rip = Ipv4Addr::new(*payload.get(12)?, *payload.get(13)?, *payload.get(14)?, 0);
        let delay = (u32::from(*payload.get(15)?) << 16)
            | (u32::from(*payload.get(16)?) << 8)
            | u32::from(*payload.get(17)?);
        let bw = (u32::from(*payload.get(18)?) << 16)
            | (u32::from(*payload.get(19)?) << 8)
            | u32::from(*payload.get(20)?);
        let rel = *payload.get(22)?;
        push_if(&mut tokens, "interior", interior, 1);
        push_if(&mut tokens, "system", system, 0);
        push_if(&mut tokens, "exterior", exterior, 0);
        push_ip_if(&mut tokens, "routeip", rip, Ipv4Addr::UNSPECIFIED);
        push_if(&mut tokens, "delay", delay, 100);
        push_if(&mut tokens, "bandwidth", bw, 1000);
        push_if(&mut tokens, "reliability", rel, 255);
        26usize
    } else {
        push_if(&mut tokens, "interior", interior, 0);
        push_if(&mut tokens, "system", system, 0);
        push_if(&mut tokens, "exterior", exterior, 0);
        12usize
    };
    if let Some(raw) = payload.get(..consumed) {
        let mut copy = raw.to_vec();
        if let Some(c) = copy.get_mut(10..12) {
            c.copy_from_slice(&[0, 0]);
        }
        let expected = crate::builders::carriers::internet_checksum(&copy);
        if wire_csum != expected {
            push_hex(
                &mut tokens,
                "checksum",
                u64::from(wire_csum),
                u64::from(expected),
                4,
            );
        }
    }
    Some(ProtocolDissection {
        protocol: Protocol::Igrp,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
