//! Wrapped Encapsulating Security Payload (WESP) (`wesp`) reverse decompiler.
//!
//! Standard: RFC 5840 (IANA 141).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `wesp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_wesp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let nxthdr = *payload.first()?;
    let hdrlen = *payload.get(1)?;
    let wespflags = *payload.get(2)?;
    let reserved = *payload.get(3)?;
    let spi = c_be_u32(payload, 4)?;
    let seqnum = c_be_u32(payload, 8)?;
    let mut tokens = String::from("wesp");
    push_if(&mut tokens, "nxthdr", nxthdr, 50);
    push_if(&mut tokens, "hdrlen", hdrlen, 12);
    push_if(&mut tokens, "wespflags", wespflags, 0);
    push_if(&mut tokens, "reserved", reserved, 0);
    push_if(&mut tokens, "spi", spi, 256);
    push_if(&mut tokens, "seqnum", seqnum, 1);
    Some(ProtocolDissection {
        protocol: Protocol::Wesp,
        tokens,
        residual_payload: payload.get(12..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
