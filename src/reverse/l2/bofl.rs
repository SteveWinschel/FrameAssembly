//! Wellfleet / Nortel Breath of Life (0x8102) (`bofl`) reverse decompiler.
//!
//! Standard: Wellfleet/Bay/Nortel BOFL (EtherType 0x8102).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `bofl` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_bofl(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::bofl::DEFAULT_BODY;
    if payload.len() < 8 {
        return None;
    }
    let pdu = c_be_u32(payload, 0)?;
    let seqnum = c_be_u32(payload, 4)?;
    let mut tokens = String::from("bofl");
    push_if(&mut tokens, "pdu", pdu, 0x0101_0000);
    push_if(&mut tokens, "seqnum", seqnum, 1);
    let resid_start =
        if payload.len() >= def.len() && payload.get(8..def.len()) == def.get(8..def.len()) {
            def.len()
        } else {
            8usize
        };
    Some(ProtocolDissection {
        protocol: Protocol::Bofl,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
