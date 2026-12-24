//! Apache Tribes Heartbeat Protocol (`ath`) reverse decompiler.
//!
//! Standard: Apache Tomcat Tribes Group Communication Membership Multicast (UDP 45564).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, c_be_u64, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_ip_if, push_str_if};

/// Attempts to dissect an `ath` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ath(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 69 || payload.get(..8) != Some(b"TRIBES-B") {
        return None;
    }
    let member_len = c_be_u32(payload, 8)?;
    let alivetime = c_be_u64(payload, 12)?;
    let memberport = c_be_u32(payload, 20)?;
    let secureport = c_be_u32(payload, 24)?;
    let host_len = usize::from(*payload.get(28)?);
    if host_len != 4 {
        return None;
    }
    let hb = payload.get(29..33)?;
    let host_ip = Ipv4Addr::new(hb[0], hb[1], hb[2], hb[3]);

    let cmd_len = usize::try_from(c_be_u32(payload, 33)?).ok()?;
    let cmd_end = 37usize.checked_add(cmd_len)?;
    let cmd = core::str::from_utf8(payload.get(37..cmd_end)?).ok()?;

    let dom_len = usize::try_from(c_be_u32(payload, cmd_end)?).ok()?;
    let dom_start = cmd_end.checked_add(4)?;
    let dom_end = dom_start.checked_add(dom_len)?;
    let dom = core::str::from_utf8(payload.get(dom_start..dom_end)?).ok()?;

    let uid_end = dom_end.checked_add(16)?;
    let uid = payload.get(dom_end..uid_end)?;

    let body_len = usize::try_from(c_be_u32(payload, uid_end)?).ok()?;
    let body_start = uid_end.checked_add(4)?;
    let body_end = body_start.checked_add(body_len)?;
    let body_extra = payload.get(body_start..body_end)?;

    let trailer_end = body_end.checked_add(8)?;
    let trailer = payload.get(body_end..trailer_end)?;
    let badend = match trailer {
        b"TRIBES-E" => false,
        b"TRIBES-X" => true,
        _ => return None,
    };

    let expected_mlen = (body_end.checked_sub(12)?.checked_add(4)?) as u32;
    let mut tokens = String::from("ath");
    push_if(&mut tokens, "alivetime", alivetime, 1000);
    push_if(&mut tokens, "memberport", memberport, 4000);
    push_if(&mut tokens, "secureport", secureport, 4001);
    push_ip_if(&mut tokens, "hostip", host_ip, Ipv4Addr::new(10, 0, 0, 1));
    push_str_if(&mut tokens, "commandstr", cmd, "");
    push_str_if(&mut tokens, "domainstr", dom, "");
    push_bytes_if(&mut tokens, "uniqueid", uid, &[0x01u8; 16]);
    push_bytes_if(&mut tokens, "bodyhex", body_extra, &[]);
    push_if(&mut tokens, "memberlen", member_len, expected_mlen);
    push_flag_if(&mut tokens, "badend", badend);

    Some(ProtocolDissection {
        protocol: Protocol::Ath,
        tokens,
        residual_payload: payload.get(trailer_end..)?.to_vec(),
        explicit_transport: None,
    })
}
