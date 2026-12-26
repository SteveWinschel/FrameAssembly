//! Raw Frame Relay over Ethernet (0x6559) (`rawfr`) reverse decompiler.
//!
//! Standard: RFC 1701 / ITU-T Q.922 (EtherType 0x6559).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `rawfr` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rawfr(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::rawfr::DEFAULT_BODY;
    let body = payload.get(..def.len())?;
    let b0 = *body.first()?;
    let b1 = *body.get(1)?;
    let b2 = *body.get(2)?;
    let b3 = *body.get(3)?;
    if b2 != 0x03 || (b0 & 0x03) != 0 || (b1 & 0x03) != 0x01 || body.get(4..) != def.get(4..) {
        return None;
    }
    let dlci = (u16::from(b0 >> 2) << 4) | u16::from(b1 >> 4);
    let fecn = (b1 & 0x08) != 0;
    let becn = (b1 & 0x04) != 0;
    let mut tokens = String::from("rawfr");
    push_if(&mut tokens, "dlci", dlci, 36);
    if fecn {
        tokens.push_str(" fecn");
    }
    if becn {
        tokens.push_str(" becn");
    }
    push_if(&mut tokens, "frnlpid", b3, 0xCC);
    Some(ProtocolDissection {
        protocol: Protocol::Rawfr,
        tokens,
        residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
