//! ISO Transport Protocol Class 4 (ISO-TP4) (`isotp4`) reverse decompiler.
//!
//! Standard: RFC 905 / ISO/IEC 8073 (IANA 29).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `isotp4` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_isotp4(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 9 {
        return None;
    }
    let tpducode = *payload.get(1)?;
    if tpducode == 0x40 {
        return None;
    }
    let li = *payload.first()?;
    let dstref = c_be_u16(payload, 2)?;
    let srcref = c_be_u16(payload, 4)?;
    let tpdunr = *payload.get(6)?;
    let checksum = c_be_u16(payload, 7)?;
    let mut tokens = String::from("isotp4");
    push_if(&mut tokens, "li", li, 6);
    push_if(&mut tokens, "tpducode", tpducode, 0xF0);
    push_if(&mut tokens, "dstref", dstref, 1);
    push_if(&mut tokens, "srcref", srcref, 0);
    push_if(&mut tokens, "tpdunr", tpdunr, 0x80);
    push_if(&mut tokens, "checksum", checksum, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Isotp4,
        tokens,
        residual_payload: payload.get(9..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
