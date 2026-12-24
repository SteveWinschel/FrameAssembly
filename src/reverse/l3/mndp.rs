//! MikroTik Neighbor Discovery Protocol (MNDP) (`mndp`) reverse decompiler.
//!
//! Standard: MikroTik MNDP Specification (UDP 5678).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_le_u32};
use crate::reverse::{push_if, push_ip_if, push_mac_if, push_str_if};
use alloc::string::String;
use core::net::Ipv6Addr;

/// Attempts to dissect a `mndp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mndp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let ttlval = c_be_u16(payload, 0)?;
    let seqno = c_be_u16(payload, 2)?;
    let mut tokens = String::from("mndp");
    push_if(&mut tokens, "ttlval", ttlval, 0);
    push_if(&mut tokens, "seqno", seqno, 1);
    let mut pos = 4usize;
    while pos + 4 <= payload.len() {
        let t = c_be_u16(payload, pos)?;
        let l = usize::from(c_be_u16(payload, pos + 2)?);
        if pos + 4 + l > payload.len() {
            break;
        }
        let val = payload.get(pos + 4..pos + 4 + l)?;
        match t {
            1 if val.len() == 6 => push_mac_if(
                &mut tokens,
                "macaddr",
                [val[0], val[1], val[2], val[3], val[4], val[5]],
                [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            ),
            5 => {
                if let Ok(s) = core::str::from_utf8(val) {
                    push_str_if(&mut tokens, "identity", s, "");
                }
            }
            7 => {
                if let Ok(s) = core::str::from_utf8(val) {
                    push_str_if(&mut tokens, "versionstr", s, "");
                }
            }
            8 => {
                if let Ok(s) = core::str::from_utf8(val) {
                    push_str_if(&mut tokens, "platform", s, "");
                }
            }
            10 if val.len() == 4 => push_if(&mut tokens, "uptime", c_le_u32(val, 0)?, 0),
            11 => {
                if let Ok(s) = core::str::from_utf8(val) {
                    push_str_if(&mut tokens, "softid", s, "");
                }
            }
            12 => {
                if let Ok(s) = core::str::from_utf8(val) {
                    push_str_if(&mut tokens, "board", s, "");
                }
            }
            15 if val.len() == 16 => {
                let mut o = [0u8; 16];
                o.copy_from_slice(val);
                push_ip_if(
                    &mut tokens,
                    "ipv6addr",
                    Ipv6Addr::from(o),
                    Ipv6Addr::UNSPECIFIED,
                );
            }
            16 => {
                if let Ok(s) = core::str::from_utf8(val) {
                    push_str_if(&mut tokens, "iface", s, "");
                }
            }
            _ => break,
        }
        pos += 4 + l;
    }
    Some(ProtocolDissection {
        protocol: Protocol::Mndp,
        tokens,
        residual_payload: payload.get(pos..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
