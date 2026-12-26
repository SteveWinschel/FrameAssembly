//! DVB SimulCrypt (ETSI TS 103 197) (`simulcrypt`) reverse decompiler.
//!
//! Standard: ETSI TS 103 197 (DVB SimulCrypt Head-End Architecture & Synchronisation).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default 1-byte TLV parameter value preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0x01];

/// Attempts to dissect a `simulcrypt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_simulcrypt(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 9 {
        return None;
    }
    let version = *payload.first()?;
    if !(1..=5).contains(&version) {
        return None;
    }
    let msgtype = c_be_u16(payload, 1)?;
    let msglen = c_be_u16(payload, 3)?;
    let paramtype = c_be_u16(payload, 5)?;
    let paramlen = c_be_u16(payload, 7)?;
    let data = payload.get(9..)?;
    let default_paramlen = u16::try_from(data.len()).unwrap_or(u16::MAX);
    let default_msglen = u16::try_from(4usize.saturating_add(data.len())).unwrap_or(u16::MAX);

    let mut tokens = String::from("simulcrypt");
    push_if(&mut tokens, "version", version, 3);
    push_if(&mut tokens, "msgtype", msgtype, 1);
    push_if(&mut tokens, "msglen", msglen, default_msglen);
    push_if(&mut tokens, "paramtype", paramtype, 0x000E);
    push_if(&mut tokens, "paramlen", paramlen, default_paramlen);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Simulcrypt,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
