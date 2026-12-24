//! WAVE Short Message Protocol (IEEE 1609.3 WSMP) (`wsmp`) reverse decompiler.
//!
//! Standard: IEEE Std 1609.3-2016.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, push_bool_if, push_bytes_if};
use crate::reverse::{push_hex, push_if};
use alloc::string::String;

/// Attempts to dissect a `wsmp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_wsmp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let b0 = *payload.first()?;
    let ver = b0 & 0x0F;
    let mut tokens = String::from("wsmp");
    if ver >= 3 {
        let subtype = (b0 >> 4) & 0x0F;
        let optind = (b0 & 0x08) != 0;
        let mut pos = 1usize;
        let mut ch = None;
        let mut dr = None;
        let mut tp = None;
        if optind {
            let cnt = usize::from(*payload.get(pos)?);
            pos += 1;
            for _ in 0..cnt {
                let eid = *payload.get(pos)?;
                let elen = usize::from(*payload.get(pos + 1)?);
                pos += 2;
                let ev = payload.get(pos..pos.checked_add(elen)?)?;
                if eid == 15 && ev.len() == 1 {
                    ch = Some(ev[0]);
                }
                if eid == 16 && ev.len() == 1 {
                    dr = Some(ev[0]);
                }
                if eid == 4 && ev.len() == 1 {
                    tp = Some(ev[0] as i8);
                }
                pos += elen;
            }
        }
        let tpid = *payload.get(pos)?;
        let psid = u32::from(*payload.get(pos + 1)?);
        let wsmlen = usize::from(*payload.get(pos + 2)?);
        pos += 3;
        let data = payload.get(pos..pos.checked_add(wsmlen)?)?;
        pos += wsmlen;
        push_if(&mut tokens, "version", ver, 2);
        push_if(&mut tokens, "subtype", subtype, 0);
        push_bool_if(&mut tokens, "optind", optind, false);
        push_if(&mut tokens, "tpid", tpid, 0);
        push_hex(&mut tokens, "psid", u64::from(psid), 0x20, 2);
        if let Some(v) = ch {
            push_if(&mut tokens, "channel", v, 0);
        }
        if let Some(v) = dr {
            push_if(&mut tokens, "datarate", v, 0);
        }
        if let Some(v) = tp {
            push_if(&mut tokens, "txpower", v, 0);
        }
        push_if(&mut tokens, "wsmlen", wsmlen as u16, 4);
        push_bytes_if(&mut tokens, "wsmdata", data, b"TEST");
        return Some(ProtocolDissection {
            protocol: Protocol::Wsmp,
            tokens,
            residual_payload: payload.get(pos..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    let psid = u32::from(*payload.get(1)?);
    let mut pos = 2usize;
    let mut ch = None;
    let mut dr = None;
    let mut tp = None;
    while pos + 3 <= payload.len() {
        let eid = *payload.get(pos)?;
        let elen = *payload.get(pos + 1)?;
        if !matches!(eid, 4 | 15 | 16) || elen != 1 {
            break;
        }
        let elen_u = usize::from(elen);
        pos += 2;
        let ev = payload.get(pos..pos.checked_add(elen_u)?)?;
        if eid == 15 {
            ch = ev.first().copied();
        }
        if eid == 16 {
            dr = ev.first().copied();
        }
        if eid == 4 {
            tp = ev.first().map(|&b| b as i8);
        }
        pos += elen_u;
    }
    let elemid = *payload.get(pos)?;
    let wsmlen = usize::from(c_be_u16(payload, pos + 1)?);
    pos += 3;
    let data = payload.get(pos..pos.checked_add(wsmlen)?)?;
    pos += wsmlen;
    push_if(&mut tokens, "version", ver, 2);
    push_hex(&mut tokens, "psid", u64::from(psid), 0x20, 2);
    push_hex(&mut tokens, "elemid", u64::from(elemid), 0x80, 2);
    if let Some(v) = ch {
        push_if(&mut tokens, "channel", v, 0);
    }
    if let Some(v) = dr {
        push_if(&mut tokens, "datarate", v, 0);
    }
    if let Some(v) = tp {
        push_if(&mut tokens, "txpower", v, 0);
    }
    push_if(&mut tokens, "wsmlen", wsmlen as u16, 4);
    push_bytes_if(&mut tokens, "wsmdata", data, b"TEST");
    Some(ProtocolDissection {
        protocol: Protocol::Wsmp,
        tokens,
        residual_payload: payload.get(pos..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
