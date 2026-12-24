//! Internet Group Membership Authentication Protocol (`igap`) reverse decompiler.
//!
//! Standard: draft-hayashi-igap (IGMP message types 0x41/0x42).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_ip_if};

/// Attempts to dissect an `igap` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_igap(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::igap::DEFAULT_BODY;
    if payload.len() < 8 {
        return None;
    }
    let msgtype = *payload.first()?;
    if msgtype != 0x41 && msgtype != 0x42 {
        return None;
    }
    let grp_b: [u8; 4] = payload.get(4..8)?.try_into().ok()?;
    let group = Ipv4Addr::from(grp_b);
    let mut tokens = String::from("igap");
    push_if(&mut tokens, "msgtype", msgtype, 0x42);
    push_ip_if(&mut tokens, "group", group, Ipv4Addr::new(239, 1, 1, 1));
    let resid_start =
        if payload.len() >= def.len() && payload.get(8..def.len()) == def.get(8..def.len()) {
            def.len()
        } else {
            8usize
        };
    Some(ProtocolDissection {
        protocol: Protocol::Igap,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
