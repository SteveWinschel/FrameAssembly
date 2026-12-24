//! Space Communications Protocol Standards NP (SCPS-NP) (`scps`) reverse decompiler.
//!
//! Standard: CCSDS 713.0-B-1 / ISO 15891 (IANA 105).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `scps` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_scps(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 5 {
        return None;
    }
    let first = c_be_u16(payload, 0)?;
    let vpi = u8::try_from((first >> 13) & 0x07).unwrap_or(0);
    let plen = first & 0x1FFF;
    let tpid = *payload.get(2)?;
    let control = *payload.get(3)?;
    let bqos = *payload.get(4)?;
    let mut tokens = String::from("scps");
    push_if(&mut tokens, "vpi", vpi, 6);
    push_if(&mut tokens, "plen", plen, 5);
    push_if(&mut tokens, "tpid", tpid, 6);
    push_if(&mut tokens, "control", control, 0);
    push_if(&mut tokens, "bqos", bqos, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Scps,
        tokens,
        residual_payload: payload.get(5..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
