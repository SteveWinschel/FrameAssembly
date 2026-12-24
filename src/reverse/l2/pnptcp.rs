//! PROFINET Precision Transparent Clock Protocol (`pnptcp`) reverse decompiler.
//!
//! Standard: IEC 61158 / PROFINET PTCP (EtherType 0x8892, FrameID 0xFF00..0xFF4F).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `pnptcp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pnptcp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::pnptcp::DEFAULT_BODY;
    if payload.len() < 16 {
        return None;
    }
    let fid = c_be_u16(payload, 0)?;
    if !(0xFF00..=0xFF4F).contains(&fid) {
        return None;
    }
    let mut tokens = String::from("pnptcp");
    push_if(&mut tokens, "frameid", fid, 0xFF00);
    let resid_start =
        if payload.len() >= def.len() && payload.get(2..def.len()) == def.get(2..def.len()) {
            def.len()
        } else {
            2usize
        };
    Some(ProtocolDissection {
        protocol: Protocol::Pnptcp,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
