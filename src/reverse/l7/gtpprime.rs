//! GTP' (GTP Prime) Charging (`gtpprime`) reverse decompiler.
//!
//! Standard: 3GPP TS 32.295.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_ip_if};
use alloc::string::String;
use core::fmt::Write as _;
use core::net::Ipv4Addr;

/// Attempts to dissect a `gtpprime` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gtpprime(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    let flags = *payload.first()?;
    if (flags & 0x10) != 0 {
        return None;
    }
    let msgtype = *payload.get(1)?;
    let plen = usize::from(c_be_u16(payload, 2)?);
    let end = 6usize.checked_add(plen)?;
    if end > payload.len() {
        return None;
    }
    let seqnum = c_be_u16(payload, 4)?;
    let mut tokens = String::from("gtpprime");
    match msgtype {
        1 => {}
        2 => push_flag_if(&mut tokens, "echoreply", true),
        3 => push_flag_if(&mut tokens, "versionnotsup", true),
        4 => push_flag_if(&mut tokens, "nodealive", true),
        5 => push_flag_if(&mut tokens, "nodealiveresp", true),
        6 => push_flag_if(&mut tokens, "redirectreq", true),
        7 => push_flag_if(&mut tokens, "redirectresp", true),
        240 => push_flag_if(&mut tokens, "datarecordreq", true),
        241 => push_flag_if(&mut tokens, "datarecordresp", true),
        other => push_if(&mut tokens, "msgtype", other, 1),
    }
    let ver = flags >> 5;
    if (flags & 0x1F) == 0x0E {
        push_if(&mut tokens, "version", ver, 2);
    } else {
        push_if(&mut tokens, "flags", flags, 0x4E);
    }
    push_if(&mut tokens, "seqnum", seqnum, 1);

    let mut pos = 6usize;
    while pos < end {
        let ie = *payload.get(pos)?;
        if ie == 1 && pos + 2 <= end {
            let cause = *payload.get(pos + 1)?;
            let _ = write!(tokens, " cause {cause}");
            pos += 2;
        } else if ie == 133 && pos + 7 <= end && c_be_u16(payload, pos + 1)? == 4 {
            let &[a, b, c, d] = payload.get(pos + 3..pos + 7)? else {
                return None;
            };
            push_ip_if(
                &mut tokens,
                "nodeaddr",
                Ipv4Addr::new(a, b, c, d),
                Ipv4Addr::UNSPECIFIED,
            );
            pos += 7;
        } else {
            break;
        }
    }
    Some(ProtocolDissection {
        protocol: Protocol::Gtpprime,
        tokens,
        residual_payload: payload.get(pos..)?.to_vec(),
        explicit_transport: None,
    })
}
