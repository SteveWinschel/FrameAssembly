//! Gadu-Gadu IM Protocol (`gadugadu`) reverse decompiler.
//!
//! Standard: Gadu-Gadu Binary Protocol (TCP 8074).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_ip_if, push_str_if, sd};

/// Attempts to dissect a `gadugadu` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gadugadu(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let pkttype = c_le_u32(payload, 0)?;
    let pkt_len = usize::try_from(c_le_u32(payload, 4)?).ok()?;
    let total_len = 8usize.checked_add(pkt_len)?;
    if total_len > payload.len() {
        return None;
    }

    let mut tokens = String::from("gadugadu");
    push_hex(&mut tokens, "pkttype", u64::from(pkttype), 0x0015, 4);

    if pkt_len > 0 {
        let pbody = payload.get(8..total_len)?;
        if matches!(pkttype, 0x000b | 0x002d) && pbody.len() >= 12 {
            let uin = c_le_u32(pbody, 0)?;
            let msgseq = c_le_u32(pbody, 4)?;
            let clientstatus = c_le_u32(pbody, 8)?;
            let msgtext = core::str::from_utf8(pbody.get(12..)?).ok()?;
            push_if(&mut tokens, "uin", uin, 0);
            push_if(&mut tokens, "clientstatus", clientstatus, 0);
            push_if(&mut tokens, "msgseq", msgseq, 0);
            push_str_if(&mut tokens, "msgtext", msgtext, "");
        } else if pbody.len() >= 27 {
            let uin = c_le_u32(pbody, 0)?;
            let hashtype = *pbody.get(4)?;
            let hlen = usize::from(*pbody.get(5)?);
            let hend = 6usize.checked_add(hlen)?;
            let loginhash = pbody.get(6..hend)?;
            let clientstatus = c_le_u32(pbody, hend)?;
            let clientproto = c_le_u32(pbody, hend + 4)?;
            let ip_octets: [u8; 4] = pbody.get(hend + 8..hend + 12)?.try_into().ok()?;
            let localip = Ipv4Addr::from(ip_octets);
            let localport = c_le_u16(pbody, hend + 12)?;
            let vlen = usize::from(*pbody.get(hend + 14)?);
            let vstart = hend.checked_add(15)?;
            let vend = vstart.checked_add(vlen)?;
            let clientver = core::str::from_utf8(pbody.get(vstart..vend)?).ok()?;
            let msgseq = c_le_u32(pbody, vend)?;
            let mlen = usize::from(c_le_u16(pbody, vend + 4)?);
            let mstart = vend.checked_add(6)?;
            let mend = mstart.checked_add(mlen)?;
            if mend != pbody.len() {
                return None;
            }
            let msgtext = core::str::from_utf8(pbody.get(mstart..mend)?).ok()?;

            push_if(&mut tokens, "uin", uin, 0);
            push_if(&mut tokens, "hashtype", hashtype, 2);
            push_bytes_if(&mut tokens, "loginhash", loginhash, &[]);
            push_if(&mut tokens, "clientstatus", clientstatus, 0);
            push_if(&mut tokens, "clientproto", clientproto, 0);
            push_str_if(&mut tokens, "clientver", clientver, "");
            push_ip_if(&mut tokens, "localip", localip, Ipv4Addr::new(0, 0, 0, 0));
            push_if(&mut tokens, "localport", localport, 0);
            push_if(&mut tokens, "msgseq", msgseq, 0);
            push_str_if(&mut tokens, "msgtext", msgtext, "");
        } else {
            return None;
        }
    }

    let residual = payload.get(total_len..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Gadugadu, tokens, residual))
}
