//! Microsoft WINS Replication Protocol (WINS-R) (`winsrepl`) reverse decompiler.
//!
//! Standard: Microsoft MS-WINSRA (TCP 42).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_ip_if, push_str_if};

/// Attempts to dissect a `winsrepl` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_winsrepl(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 24 {
        return None;
    }
    let wrsize = c_be_u32(payload, 0)?;
    let frame_end = 4usize.checked_add(usize::try_from(wrsize).ok()?)?;
    let assocctx = c_be_u32(payload, 8)?;
    let msgtype = c_be_u32(payload, 12)?;
    if msgtype > 3 {
        return None;
    }
    let wrop = c_be_u32(payload, 16)?;

    let (ext, residual, size_override) = if frame_end >= 24 && frame_end <= payload.len() {
        (
            payload.get(24..frame_end)?,
            payload.get(frame_end..)?,
            false,
        )
    } else {
        (payload.get(24..)?, &[][..], true)
    };

    let mut tokens = String::from("winsrepl");
    push_hex(&mut tokens, "wrop", u64::from(wrop), 0x7800, 4);
    push_if(&mut tokens, "assocctx", assocctx, 0);
    push_if(&mut tokens, "msgtype", msgtype, 0);

    if ext.len() >= 31 {
        let minor = c_be_u16(ext, 0)?;
        let major = c_be_u16(ext, 2)?;
        let repmsg = *ext.get(4)?;
        let ob = ext.get(5..9)?;
        let owner = Ipv4Addr::new(ob[0], ob[1], ob[2], ob[3]);
        let maxver = c_be_u64(ext, 9)?;
        let minver = c_be_u64(ext, 17)?;
        let rb = ext.get(25..29)?;
        let record = Ipv4Addr::new(rb[0], rb[1], rb[2], rb[3]);
        let nblen = usize::from(c_be_u16(ext, 29)?);
        let nb_end = 31usize.checked_add(nblen)?;
        let nb = core::str::from_utf8(ext.get(31..nb_end)?).ok()?;
        push_if(&mut tokens, "minorver", minor, 1);
        push_if(&mut tokens, "majorver", major, 1);
        push_if(&mut tokens, "repmsg", repmsg, 0);
        push_ip_if(&mut tokens, "ownerip", owner, Ipv4Addr::new(10, 0, 0, 1));
        push_if(&mut tokens, "maxver", maxver, 0);
        push_if(&mut tokens, "minver", minver, 0);
        push_ip_if(&mut tokens, "recordip", record, Ipv4Addr::new(10, 0, 0, 2));
        push_str_if(&mut tokens, "nbname", nb, "");
    }

    if size_override {
        push_if(&mut tokens, "wrsize", wrsize, (20 + ext.len()) as u32);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Winsrepl,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
