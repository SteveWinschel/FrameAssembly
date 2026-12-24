//! Cisco PIM Auto-RP (`autorp`) reverse decompiler.
//!
//! Standard: Cisco Auto-RP (IANA UDP 496 pim-rp-disc).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, push_bool_if};
use crate::reverse::{push_if, push_ip_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `autorp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_autorp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 19 {
        return None;
    }
    let b0 = *payload.first()?;
    let ver = (b0 >> 4) & 0x0F;
    let msgtype = b0 & 0x0F;
    let rpcount = *payload.get(1)?;
    let holdtime = c_be_u16(payload, 2)?;
    let rp = Ipv4Addr::new(
        *payload.get(8)?,
        *payload.get(9)?,
        *payload.get(10)?,
        *payload.get(11)?,
    );
    let pimver = *payload.get(12)?;
    let negative = *payload.get(13)? != 0;
    let plen = *payload.get(14)?;
    let grp = Ipv4Addr::new(
        *payload.get(15)?,
        *payload.get(16)?,
        *payload.get(17)?,
        *payload.get(18)?,
    );
    let mut tokens = String::from("autorp");
    push_if(&mut tokens, "version", ver, 1);
    push_if(&mut tokens, "msgtype", msgtype, 2);
    push_if(&mut tokens, "rpcount", rpcount, 1);
    push_if(&mut tokens, "holdtime", holdtime, 180);
    push_ip_if(&mut tokens, "rpaddr", rp, Ipv4Addr::new(10, 0, 0, 2));
    push_if(&mut tokens, "pimver", pimver, 1);
    push_bool_if(&mut tokens, "negative", negative, false);
    push_if(&mut tokens, "prefixlen", plen, 4);
    push_ip_if(&mut tokens, "groupaddr", grp, Ipv4Addr::new(224, 0, 0, 0));
    Some(ProtocolDissection {
        protocol: Protocol::Autorp,
        tokens,
        residual_payload: payload.get(19..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
