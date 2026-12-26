//! swIPe IP Security Protocol (`swipe`) reverse decompiler.
//!
//! Standard: Ioannidis & Blaze (swIPe, Columbia 1993) / IANA 53.

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower, push_if};

/// Attempts to dissect a `swipe` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_swipe(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::swipe::DEFAULT_BODY;
    let inner = def.get(2..)?;
    let ptype = *payload.first()?;
    let hdrlen = *payload.get(1)?;
    if payload.get(2..def.len()) == Some(inner) {
        let mut tokens = String::from("swipe");
        push_if(&mut tokens, "ptype", ptype, 0);
        push_if(&mut tokens, "hdrlen", hdrlen, 2);
        return Some(ProtocolDissection {
            protocol: Protocol::Swipe,
            tokens,
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    if payload.len() >= 10 + inner.len() {
        let inner_pos = payload
            .windows(inner.len())
            .enumerate()
            .skip(10)
            .find_map(|(idx, win)| (win == inner).then_some(idx))?;
        let policyid = u32::from_be_bytes(payload.get(2..6)?.try_into().ok()?);
        let pktseq = u32::from_be_bytes(payload.get(6..10)?.try_into().ok()?);
        let auth = payload.get(10..inner_pos)?;
        let auto_hdrlen = u8::try_from(inner_pos).unwrap_or(u8::MAX);
        let mut tokens = String::from("swipe");
        push_if(&mut tokens, "ptype", ptype, 0);
        push_if(&mut tokens, "hdrlen", hdrlen, auto_hdrlen);
        if policyid != 0 || (pktseq == 0 && auth.is_empty()) {
            let _ = write!(tokens, " policyid {policyid}");
        }
        push_if(&mut tokens, "pktseq", pktseq, 0);
        if !auth.is_empty() {
            let _ = write!(tokens, " auth \"{}\"", bytes_to_hex_lower(auth));
        }
        return Some(ProtocolDissection {
            protocol: Protocol::Swipe,
            tokens,
            residual_payload: payload
                .get(inner_pos + inner.len()..)
                .unwrap_or(&[])
                .to_vec(),
            explicit_transport: None,
        });
    }
    None
}
