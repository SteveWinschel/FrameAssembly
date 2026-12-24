//! SERCOS III Industrial Ethernet (`siii`) reverse decompiler.
//!
//! Standard: IEC 61158 / SERCOS III (EtherType 0x88CD).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `siii` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_siii(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::siii::DEFAULT_BODY;
    if payload.len() < 6 {
        return None;
    }
    let mstctrl = *payload.first()?;
    let phase = *payload.get(1)? & 0x0F;
    if matches!(mstctrl, 0x20 | 0x21 | 0x60) && phase <= 4 {
        return None;
    }
    let mut tokens = String::from("siii");
    push_if(&mut tokens, "mstctrl", mstctrl, 0);
    push_if(&mut tokens, "phase", phase, 0);
    let resid_start =
        if payload.len() >= def.len() && payload.get(2..def.len()) == def.get(2..def.len()) {
            def.len()
        } else {
            2usize
        };
    Some(ProtocolDissection {
        protocol: Protocol::Siii,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
