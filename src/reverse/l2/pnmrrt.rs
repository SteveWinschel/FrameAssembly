//! PROFINET Media Redundancy Real-Time (`pnmrrt`) reverse decompiler.
//!
//! Standard: IEC 61158 / PROFINET MRRT (EtherType 0x8892, FrameID 0xFF60).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `pnmrrt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pnmrrt(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::pnmrrt::DEFAULT_BODY;
    if payload.len() < 4 {
        return None;
    }
    let fid = c_be_u16(payload, 0)?;
    if !(0xFF60..=0xFF6F).contains(&fid) {
        return None;
    }
    let ver = *payload.get(2)?;
    let mut tokens = String::from("pnmrrt");
    push_if(&mut tokens, "frameid", fid, 0xFF60);
    push_if(&mut tokens, "version", ver, 1);
    let resid_start =
        if payload.len() >= def.len() && payload.get(3..def.len()) == def.get(3..def.len()) {
            def.len()
        } else {
            3usize
        };
    Some(ProtocolDissection {
        protocol: Protocol::Pnmrrt,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
