//! Telkonet Powerline Protocol (0x88A1) (`telkonet`) reverse decompiler.
//!
//! Standard: Telkonet Powerline Communications (EtherType 0x88A1).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower, push_if};

/// Attempts to dissect a `telkonet` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_telkonet(payload: &[u8]) -> Option<ProtocolDissection> {
    let tktype = *payload.first()?;
    let def = crate::builders::l2::telkonet::DEFAULT_BODY;
    let mut tokens = String::from("telkonet");
    push_if(&mut tokens, "tktype", tktype, 0x01);
    let residual_payload = if payload.len() >= def.len()
        && payload
            .get(1..def.len())
            .is_some_and(|s| s.iter().all(|&b| b == 0))
    {
        payload.get(def.len()..).unwrap_or(&[]).to_vec()
    } else {
        let tkdata = payload.get(1..).unwrap_or(&[]);
        let _ = write!(tokens, " tkdata \"{}\"", bytes_to_hex_lower(tkdata));
        Vec::new()
    };
    Some(ProtocolDissection {
        protocol: Protocol::Telkonet,
        tokens,
        residual_payload,
        explicit_transport: None,
    })
}
