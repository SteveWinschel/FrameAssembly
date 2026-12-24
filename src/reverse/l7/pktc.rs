//! PacketCable KMM Security (`pktc`) reverse decompiler.
//!
//! Standard: PacketCable PKT-SP-SEC.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;
use alloc::vec::Vec;

/// Attempts to dissect a `pktc` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pktc(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 3 {
        return None;
    }
    let kmmid = *payload.first()?;
    let doi = *payload.get(1)?;
    let version = *payload.get(2)?;
    let mut tokens = String::from("pktc");
    match kmmid {
        7 => {}
        1 => push_flag_if(&mut tokens, "wakeup", true),
        2 => push_flag_if(&mut tokens, "apreq", true),
        3 => push_flag_if(&mut tokens, "aprep", true),
        5 => push_flag_if(&mut tokens, "rekey", true),
        other => push_if(&mut tokens, "kmmid", other, 7),
    }
    push_if(&mut tokens, "doi", doi, 1);
    push_if(&mut tokens, "version", version, 0x10);
    let pos = if kmmid == 7 {
        let errcode = c_be_u16(payload, 3)?;
        push_if(&mut tokens, "errcode", errcode, 1);
        5usize
    } else {
        3usize
    };
    push_bytes_if(&mut tokens, "body", payload.get(pos..)?, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Pktc,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
