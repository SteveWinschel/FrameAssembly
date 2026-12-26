//! Broadcom/Bosch BRP Protocol (`brp`) reverse decompiler.
//!
//! Standard: Wireshark BRP UDP Dissector (packet-brp.c).

use alloc::string::String;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if, push_ip_if, sd};

/// Attempts to dissect a `brp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_brp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let brptype = *payload.first()?;
    let trans = *payload.get(1)?;
    let ver = *payload.get(2)?;
    let stat = *payload.get(3)?;
    let src_b: [u8; 4] = payload.get(4..8)?.try_into().ok()?;
    let dst_b: [u8; 4] = payload.get(8..12)?.try_into().ok()?;
    let srcip = Ipv4Addr::from(src_b);
    let dstip = Ipv4Addr::from(dst_b);
    let body = payload.get(12..).unwrap_or(&[]);

    let mut t = String::from("brp");
    push_if(&mut t, "brptype", brptype, 1);
    push_if(&mut t, "trans", trans, 1);
    push_if(&mut t, "ver", ver, 1);
    push_if(&mut t, "stat", stat, 0);
    push_ip_if(&mut t, "srcip", srcip, Ipv4Addr::new(10, 0, 0, 1));
    push_ip_if(&mut t, "dstip", dstip, Ipv4Addr::new(10, 0, 0, 2));
    push_bytes_if(
        &mut t,
        "body",
        body,
        crate::builders::l7::brp::DEFAULT_TRAILER,
    );
    Some(sd(Protocol::Brp, t, Vec::new()))
}
