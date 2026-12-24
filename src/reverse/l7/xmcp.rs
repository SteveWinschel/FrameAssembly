//! eXtensible Messaging Client Protocol (XMCP) (`xmcp`) reverse decompiler.
//!
//! Standard: Cisco XMCP Draft (STUN-derived, TCP 4788).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if};

/// Attempts to dissect an `xmcp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_xmcp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20 {
        return None;
    }
    let msgtype = c_be_u16(payload, 0)?;
    if (msgtype & 0xc000) != 0 {
        return None;
    }
    let msg_len = usize::from(c_be_u16(payload, 2)?);
    let magic = c_be_u32(payload, 4)?;
    if magic != 0x7f5a_6842 {
        return None;
    }
    let txid = payload.get(8..20)?;
    let attrs_end = 20usize.checked_add(msg_len)?;
    if attrs_end > payload.len() {
        return None;
    }

    let class = (((msgtype >> 4) & 1) | ((msgtype >> 7) & 2)) as u8;
    let method = (msgtype & 0x000f) | ((msgtype >> 1) & 0x0070) | ((msgtype >> 2) & 0x0f80);

    let mut tokens = String::from("xmcp");
    push_if(&mut tokens, "msgclass", class, 0);
    push_if(&mut tokens, "msgmethod", method, 1);
    push_bytes_if(&mut tokens, "txid", txid, &[0u8; 12]);
    push_hex(&mut tokens, "magic", u64::from(magic), 0x7f5a_6842, 8);

    let mut pos = 20usize;
    while pos < attrs_end {
        if pos.checked_add(4)? > attrs_end {
            return None;
        }
        let atype = c_be_u16(payload, pos)?;
        let alen = usize::from(c_be_u16(payload, pos + 2)?);
        let v_start = pos.checked_add(4)?;
        let v_end = v_start.checked_add(alen)?;
        if v_end > attrs_end {
            return None;
        }
        let val = payload.get(v_start..v_end)?;
        match atype {
            0x0006 => push_str_if(&mut tokens, "username", core::str::from_utf8(val).ok()?, ""),
            0x0009 if val.len() >= 4 => {
                let code = u16::from(*val.get(2)?) * 100 + u16::from(*val.get(3)?);
                let reason = core::str::from_utf8(val.get(4..)?).ok()?;
                push_if(&mut tokens, "errcode", code, 0);
                push_str_if(&mut tokens, "reason", reason, "");
            }
            0x0014 => push_str_if(&mut tokens, "realm", core::str::from_utf8(val).ok()?, ""),
            0x0015 => push_str_if(&mut tokens, "nonce", core::str::from_utf8(val).ok()?, ""),
            0x0019 => push_str_if(
                &mut tokens,
                "clientname",
                core::str::from_utf8(val).ok()?,
                "",
            ),
            0x001a if val.len() == 4 => {
                push_if(&mut tokens, "clienthandle", c_be_u32(val, 0)?, 0);
            }
            0x001b => push_str_if(
                &mut tokens,
                "domainname",
                core::str::from_utf8(val).ok()?,
                "",
            ),
            0x001c if val.len() == 4 => {
                push_if(&mut tokens, "serviceid", c_be_u16(val, 0)?, 0);
                push_if(&mut tokens, "servicever", c_be_u16(val, 2)?, 0);
            }
            _ => {}
        }
        let pad = (4 - (alen % 4)) % 4;
        pos = v_end.checked_add(pad)?;
    }

    Some(ProtocolDissection {
        protocol: Protocol::Xmcp,
        tokens,
        residual_payload: payload.get(attrs_end..)?.to_vec(),
        explicit_transport: None,
    })
}
