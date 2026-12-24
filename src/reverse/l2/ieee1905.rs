//! IEEE 1905.1a Hybrid Home Networking (`ieee1905`) reverse decompiler.
//!
//! Standard: IEEE Std 1905.1-2013 / Wi-Fi EasyMesh.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, push_bool_if, push_bytes_if};
use crate::reverse::{push_hex, push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `ieee1905` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ieee1905(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 11 {
        return None;
    }
    let ver = *payload.first()?;
    let res = *payload.get(1)?;
    let msgtype = c_be_u16(payload, 2)?;
    let msgid = c_be_u16(payload, 4)?;
    let fragid = *payload.get(6)?;
    let flags = *payload.get(7)?;
    let lastfrag = (flags & 0x80) != 0;
    let relayed = (flags & 0x40) != 0;
    let mut tokens = String::from("ieee1905");
    push_if(&mut tokens, "version", ver, 0);
    push_if(&mut tokens, "reserved", res, 0);
    push_hex(&mut tokens, "msgtype", u64::from(msgtype), 0, 4);
    push_if(&mut tokens, "msgid", msgid, 1);
    push_if(&mut tokens, "fragid", fragid, 0);
    push_bool_if(&mut tokens, "lastfrag", lastfrag, true);
    push_bool_if(&mut tokens, "relayed", relayed, false);
    let mut pos = 8usize;
    while pos + 3 <= payload.len() {
        let t = *payload.get(pos)?;
        let l = usize::from(c_be_u16(payload, pos + 1)?);
        pos += 3;
        if t == 0 {
            break;
        }
        let val = payload.get(pos..pos.checked_add(l)?)?;
        if t == 1 && val.len() == 6 {
            push_mac_if(
                &mut tokens,
                "almac",
                [val[0], val[1], val[2], val[3], val[4], val[5]],
                [0; 6],
            );
        } else if t == 2 && val.len() == 6 {
            push_mac_if(
                &mut tokens,
                "macaddr",
                [val[0], val[1], val[2], val[3], val[4], val[5]],
                [0; 6],
            );
        } else if t == 11 {
            push_bytes_if(&mut tokens, "vendoroui", val, &[]);
        }
        pos += l;
    }
    Some(ProtocolDissection {
        protocol: Protocol::Ieee1905,
        tokens,
        residual_payload: payload.get(pos..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
