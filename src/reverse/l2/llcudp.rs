//! Cisco LLC-over-UDP Encapsulation (UDP 12000-12004) (`llcudp`) reverse decompiler.
//!
//! Standard: Cisco Any/STUN/DLSw LLC-over-UDP (Wireshark llc.udp.port=12000-12004).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `llcudp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_llcudp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::llcudp::DEFAULT_BODY;
    if payload.len() < 3 {
        return None;
    }
    let dsap = *payload.first()?;
    let ssap = *payload.get(1)?;
    let ctrl = *payload.get(2)?;
    let data = payload.get(3..).unwrap_or(&[]);
    let mut tokens = String::from("llcudp");
    push_if(&mut tokens, "dsap", dsap, 0);
    push_if(&mut tokens, "ssap", ssap, 0);
    push_if(&mut tokens, "ctrl", ctrl, 3);
    push_bytes_if(&mut tokens, "llcdata", data, &def[3..]);
    Some(ProtocolDissection {
        protocol: Protocol::Llcudp,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
