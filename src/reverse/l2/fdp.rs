//! Foundry / Brocade Discovery Protocol (FDP) (`fdp`) reverse decompiler.
//!
//! Standard: Foundry / Brocade FDP (SNAP 00:E0:52 PID 0x2000).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{push_hex, push_if, push_ip_if, push_str_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `fdp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_fdp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12
        || payload.get(..8) != Some(&[0xAA, 0xAA, 0x03, 0x00, 0xE0, 0x52, 0x20, 0x00])
    {
        return None;
    }
    let ver = *payload.get(8)?;
    let holdtime = *payload.get(9)?;
    let wire_csum = c_be_u16(payload, 10)?;
    let mut tokens = String::from("fdp");
    push_if(&mut tokens, "version", ver, 1);
    push_if(&mut tokens, "holdtime", holdtime, 180);
    let mut pos = 12usize;
    while pos + 4 <= payload.len() {
        let t = c_be_u16(payload, pos)?;
        let tl = usize::from(c_be_u16(payload, pos + 2)?);
        if tl < 4 || pos + tl > payload.len() {
            break;
        }
        let val = payload.get(pos + 4..pos + tl)?;
        match t {
            0x0001 => {
                if let Ok(s) = core::str::from_utf8(val) {
                    push_str_if(&mut tokens, "deviceid", s, "");
                }
            }
            0x0002 if val.len() == 4 => {
                push_ip_if(
                    &mut tokens,
                    "ipaddr",
                    Ipv4Addr::new(val[0], val[1], val[2], val[3]),
                    Ipv4Addr::UNSPECIFIED,
                );
            }
            0x0003 => {
                if let Ok(s) = core::str::from_utf8(val) {
                    push_str_if(&mut tokens, "portid", s, "");
                }
            }
            0x0004 if val.len() == 4 => {
                push_hex(
                    &mut tokens,
                    "capability",
                    u64::from(c_be_u32(val, 0)?),
                    0,
                    8,
                );
            }
            0x0005 => {
                if let Ok(s) = core::str::from_utf8(val) {
                    push_str_if(&mut tokens, "software", s, "");
                }
            }
            0x0006 => {
                if let Ok(s) = core::str::from_utf8(val) {
                    push_str_if(&mut tokens, "platform", s, "");
                }
            }
            0x000A if val.len() == 2 => push_if(&mut tokens, "vlanid", c_be_u16(val, 0)?, 0),
            _ => break,
        }
        pos += tl;
    }
    if let Some(raw_fdp) = payload.get(8..pos)
        && raw_fdp.len() >= 4
    {
        let mut copy = raw_fdp.to_vec();
        if let Some(c) = copy.get_mut(2..4) {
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
        protocol: Protocol::Fdp,
        tokens,
        residual_payload: payload.get(pos..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
