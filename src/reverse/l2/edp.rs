//! Extreme Discovery Protocol (EDP) (`edp`) reverse decompiler.
//!
//! Standard: Extreme Networks EDP (SNAP 00:E0:2B PID 0x00BB).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, push_flag_if};
use crate::reverse::{push_hex, push_if, push_ip_if, push_mac_if, push_str_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `edp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_edp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 24
        || payload.get(..8) != Some(&[0xAA, 0xAA, 0x03, 0x00, 0xE0, 0x2B, 0x00, 0xBB])
    {
        return None;
    }
    let ver = *payload.get(8)?;
    let res = *payload.get(9)?;
    let length = usize::from(c_be_u16(payload, 10)?);
    let seqnum = c_be_u16(payload, 12)?;
    let wire_csum = c_be_u16(payload, 14)?;
    let sm = payload.get(18..24)?;
    let sysmac = [sm[0], sm[1], sm[2], sm[3], sm[4], sm[5]];
    let mut tokens = String::from("edp");
    push_if(&mut tokens, "version", ver, 1);
    push_if(&mut tokens, "reserved", res, 0);
    push_if(&mut tokens, "seqnum", seqnum, 1);
    push_mac_if(
        &mut tokens,
        "sysmac",
        sysmac,
        [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB],
    );
    let end = 8usize.checked_add(length)?.max(24).min(payload.len());
    let mut pos = 24usize;
    while pos + 4 <= end {
        let t = *payload.get(pos + 1)?;
        let tl = usize::from(c_be_u16(payload, pos + 2)?);
        if tl < 4 || pos + tl > end {
            break;
        }
        let val = payload.get(pos + 4..pos + tl)?;
        match t {
            0x01 => {
                if let Ok(s) = core::str::from_utf8(val) {
                    push_str_if(&mut tokens, "display", s, "");
                }
            }
            0x02 => {
                if let Ok(s) = core::str::from_utf8(val) {
                    push_str_if(&mut tokens, "info", s, "");
                }
            }
            0x05 if val.len() >= 2 => {
                let tag = c_be_u16(val, 0)?;
                push_if(&mut tokens, "vlantag", tag, 0);
                if let Ok(s) = core::str::from_utf8(val.get(2..)?) {
                    push_str_if(&mut tokens, "vlanname", s, "");
                }
            }
            0x08 if val.len() == 4 => {
                push_ip_if(
                    &mut tokens,
                    "esrpip",
                    Ipv4Addr::new(val[0], val[1], val[2], val[3]),
                    Ipv4Addr::UNSPECIFIED,
                );
            }
            0x99 => push_flag_if(&mut tokens, "nulltlv", true),
            _ => {}
        }
        pos += tl;
    }
    let edp_end = if length < 16 { pos } else { end };
    let actual_len = edp_end.saturating_sub(8);
    if length != actual_len {
        push_if(&mut tokens, "length", length as u16, actual_len as u16);
    }
    if let Some(raw_edp) = payload.get(8..edp_end)
        && raw_edp.len() >= 8
    {
        let mut copy = raw_edp.to_vec();
        if let Some(c) = copy.get_mut(6..8) {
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
        protocol: Protocol::Edp,
        tokens,
        residual_payload: payload.get(edp_end..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
