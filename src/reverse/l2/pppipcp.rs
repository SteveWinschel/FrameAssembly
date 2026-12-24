//! PPP IP Control Protocol (`pppipcp`) reverse decompiler.
//!
//! Standard: RFC 1332.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, parse_pppoe_session_body, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_ip_if, sd};

/// Attempts to dissect a `pppipcp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pppipcp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::pppipcp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Pppipcp,
            String::from("pppipcp"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    let (session_id, ppp_proto, ppp_body) = parse_pppoe_session_body(payload)?;
    if ppp_proto != 0x8021 || ppp_body.len() < 4 {
        return None;
    }
    let p_len = usize::from(c_be_u16(payload, 4)?);
    let frame_end = 6usize.checked_add(p_len)?;
    let raw_trailing = payload.get(frame_end..).unwrap_or(&[]);
    let residual = if raw_trailing.iter().all(|&b| b == 0) {
        Vec::new()
    } else {
        raw_trailing.to_vec()
    };
    let code = *ppp_body.first()?;
    let ident = *ppp_body.get(1)?;
    let cplen = usize::from(c_be_u16(ppp_body, 2)?);
    if cplen < 4 || cplen > ppp_body.len() {
        return None;
    }
    let opts = ppp_body.get(4..cplen)?;
    let mut ipaddr = Ipv4Addr::new(10, 0, 0, 1);
    let mut pridns = Ipv4Addr::UNSPECIFIED;
    let mut secdns = Ipv4Addr::UNSPECIFIED;
    let mut optdata = Vec::new();
    let mut off = 0usize;
    while off < opts.len() {
        let ot = *opts.get(off)?;
        let ol = usize::from(*opts.get(off + 1)?);
        let end = off.checked_add(ol)?;
        if ol < 2 || end > opts.len() {
            return None;
        }
        let tlv = opts.get(off..end)?;
        let val = opts.get(off + 2..end)?;
        match (ot, val.len()) {
            (3, 4) => {
                ipaddr = Ipv4Addr::new(*val.first()?, *val.get(1)?, *val.get(2)?, *val.get(3)?);
            }
            (129, 4) => {
                pridns = Ipv4Addr::new(*val.first()?, *val.get(1)?, *val.get(2)?, *val.get(3)?);
            }
            (131, 4) => {
                secdns = Ipv4Addr::new(*val.first()?, *val.get(1)?, *val.get(2)?, *val.get(3)?);
            }
            _ => optdata.extend_from_slice(tlv),
        }
        off = end;
    }
    let mut tokens = String::from("pppipcp");
    push_if(&mut tokens, "sessionid", session_id, 1);
    push_if(&mut tokens, "code", code, 1);
    push_if(&mut tokens, "ident", ident, 1);
    push_ip_if(&mut tokens, "ipaddr", ipaddr, Ipv4Addr::new(10, 0, 0, 1));
    push_ip_if(&mut tokens, "pridns", pridns, Ipv4Addr::UNSPECIFIED);
    push_ip_if(&mut tokens, "secdns", secdns, Ipv4Addr::UNSPECIFIED);
    push_bytes_if(&mut tokens, "optdata", &optdata, &[]);
    Some(sd(Protocol::Pppipcp, tokens, residual))
}
