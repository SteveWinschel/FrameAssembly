//! IEEE 802.3ah Ethernet OAM PDU (`oampdu`) reverse decompiler.
//!
//! Standard: IEEE 802.3ah Clause 57 (Slow Protocols subtype 0x03).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `oampdu` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_oampdu(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::oampdu::DEFAULT_BODY;
    if payload.len() < 4 || payload.first().copied() != Some(0x03) {
        return None;
    }
    let flags = c_be_u16(payload, 1)?;
    let code = *payload.get(3)?;
    if code <= 0x04 && payload.get(4..def.len()) != def.get(4..def.len()) {
        return None;
    }
    let mut tokens = String::from("oampdu");
    push_if(&mut tokens, "flags", flags, 80);
    push_if(&mut tokens, "code", code, 0);
    let resid_start =
        if payload.len() >= def.len() && payload.get(4..def.len()) == def.get(4..def.len()) {
            def.len()
        } else {
            4usize
        };
    Some(ProtocolDissection {
        protocol: Protocol::Oampdu,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
