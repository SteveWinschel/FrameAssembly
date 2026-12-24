//! MANET Generalized Packet Format (RFC 5498/5444) (`manet`) reverse decompiler.
//!
//! Standard: RFC 5498 / RFC 5444 (IANA 138, UDP 269).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `manet` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_manet(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 3 {
        return None;
    }
    let b0 = *payload.first()?;
    let version = (b0 >> 4) & 0x0F;
    let pktflags = b0 & 0x0F;
    let pktseq = c_be_u16(payload, 1)?;
    let mut tokens = String::from("manet");
    push_if(&mut tokens, "version", version, 0);
    push_if(&mut tokens, "pktflags", pktflags, 8);
    push_if(&mut tokens, "pktseq", pktseq, 1);
    Some(ProtocolDissection {
        protocol: Protocol::Manet,
        tokens,
        residual_payload: payload.get(3..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
