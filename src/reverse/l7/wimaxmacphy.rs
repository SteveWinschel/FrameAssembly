//! WiMAX MAC-PHY over Ethernet (NWGI) (`wimaxmacphy`) reverse decompiler.
//!
//! Standard: WiMAX Forum MAC-PHY Interface (Wireshark packet-wimaxmacphy.c).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `wimaxmacphy` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_wimaxmacphy(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let entityid = *payload.first()?;
    let msgtype = *payload.get(1)?;
    let length = c_be_u16(payload, 2)?;
    let data = payload.get(4..)?;
    let default_len = u16::try_from(payload.len()).unwrap_or(u16::MAX);

    let mut tokens = String::from("wimaxmacphy");
    push_if(&mut tokens, "entityid", entityid, 1);
    push_if(&mut tokens, "msgtype", msgtype, 2);
    push_if(&mut tokens, "length", length, default_len);
    push_bytes_if(&mut tokens, "data", data, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Wimaxmacphy,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
