//! Java Remote Method Invocation (JRMI) (`rmi`) reverse decompiler.
//!
//! Standard: Oracle Java RMI Wire Protocol (JRMI, IANA TCP 1099).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if};

/// Attempts to dissect an `rmi` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rmi(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 7 || payload.get(..4) != Some(b"JRMI") {
        return None;
    }
    let rmiver = c_be_u16(payload, 4)?;
    let rmiproto = *payload.get(6)?;
    if !matches!(rmiver, 1 | 2) || !matches!(rmiproto, 0x4b..=0x4d) {
        return None;
    }

    let mut tokens = String::from("rmi");
    push_if(&mut tokens, "rmiver", rmiver, 2);
    push_hex(&mut tokens, "rmiproto", u64::from(rmiproto), 0x4b, 2);

    let mut pos = 7usize;
    if let Some(ep_len) = c_be_u16(payload, pos) {
        let ep_len = usize::from(ep_len);
        if let Some(end) = pos.checked_add(2)?.checked_add(ep_len)?.checked_add(4)
            && end <= payload.len()
        {
            let ep_bytes = payload.get(pos + 2..pos + 2 + ep_len)?;
            if let Ok(ep) = core::str::from_utf8(ep_bytes)
                && ep.bytes().all(|b| (0x20..=0x7e).contains(&b))
            {
                let endport = c_be_u32(payload, pos + 2 + ep_len)?;
                push_str_if(&mut tokens, "endpoint", ep, "");
                push_if(&mut tokens, "endport", endport, 0);
                pos = end;
            }
        }
    }

    let mut residual = payload.get(pos..)?;
    if let Some(&msgop) = payload.get(pos)
        && (0x50..=0x54).contains(&msgop)
    {
        push_hex(&mut tokens, "msgop", u64::from(msgop), 0x50, 2);
        pos += 1;
        if let (Some(sermagic), Some(server), Some(objid)) = (
            c_be_u16(payload, pos),
            c_be_u16(payload, pos + 2),
            c_be_u64(payload, pos + 4),
        ) {
            push_hex(&mut tokens, "sermagic", u64::from(sermagic), 0xaced, 4);
            push_if(&mut tokens, "server", server, 5);
            push_if(&mut tokens, "objid", objid, 0);
            pos = pos.checked_add(12)?;
            push_bytes_if(&mut tokens, "serdata", payload.get(pos..)?, &[]);
            residual = &[];
        } else {
            residual = payload.get(pos..)?;
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::Rmi,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
