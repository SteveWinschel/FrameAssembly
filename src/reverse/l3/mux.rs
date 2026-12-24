//! Multiplexing Protocol (IEN 90 MUX) (`mux`) reverse decompiler.
//!
//! Standard: IEN 90 (IANA 18).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `mux` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mux(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let proto = *payload.first()?;
    let flags = *payload.get(1)?;
    let datalen = c_be_u16(payload, 2)?;
    let mut tokens = String::from("mux");
    push_if(&mut tokens, "proto", proto, 17);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "datalen", datalen, 4);
    Some(ProtocolDissection {
        protocol: Protocol::Mux,
        tokens,
        residual_payload: payload.get(4..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
