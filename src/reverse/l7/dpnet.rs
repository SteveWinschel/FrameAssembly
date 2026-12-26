//! Microsoft DirectPlay 8 Protocol (`dpnet`) reverse decompiler.
//!
//! Standard: Microsoft DirectPlay 8 Networking Protocol (UDP 6073).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `dpnet` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dpnet(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20 {
        return None;
    }
    let lead = *payload.first()?;
    let cmd = *payload.get(1)?;
    let msgtype = *payload.get(2)?;
    let flags = *payload.get(3)?;
    let appguid = payload.get(4..20)?;

    let mut t = String::from("dpnet");
    push_if(&mut t, "lead", lead, 0);
    push_if(&mut t, "cmd", cmd, 2);
    push_if(&mut t, "msgtype", msgtype, 0);
    push_hex(&mut t, "flags", u64::from(flags), 0, 2);
    push_bytes_if(
        &mut t,
        "appguid",
        appguid,
        crate::builders::l7::dpnet::DEFAULT_APPGUID,
    );

    if payload.len() >= 22 {
        let seqno = *payload.get(20)?;
        let nrseq = *payload.get(21)?;
        let data = payload.get(22..).unwrap_or(&[]);
        push_if(&mut t, "seqno", seqno, 0);
        push_if(&mut t, "nrseq", nrseq, 0);
        push_bytes_if(&mut t, "data", data, &[]);
        return Some(sd(Protocol::Dpnet, t, Vec::new()));
    }

    Some(sd(
        Protocol::Dpnet,
        t,
        payload.get(20..).unwrap_or(&[]).to_vec(),
    ))
}
