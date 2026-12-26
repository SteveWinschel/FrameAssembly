//! cjdns CryptoAuth (fc00) Handshake (`fc00`) reverse decompiler.
//!
//! Standard: cjdns CryptoAuth Wire Protocol.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::builders::l7::fc00::HANDSHAKE_LEN;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `fc00` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_fc00(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < HANDSHAKE_LEN {
        return None;
    }
    let sessstate = c_be_u32(payload, 0)?;
    let nonce = payload.get(4..24)?;
    let authchal = payload.get(24..36)?;
    let pubkey = payload.get(36..68)?;
    let raw_body = payload.get(68..)?;
    let body = if raw_body.len() == 52 {
        let trimmed_end = raw_body
            .iter()
            .rposition(|&b| b != 0)
            .map_or(0, |idx| idx + 1);
        raw_body.get(..trimmed_end)?
    } else {
        raw_body
    };

    let mut out = String::from("fc00");
    push_if(&mut out, "sessstate", sessstate, 0);
    push_bytes_if(&mut out, "nonce", nonce, &[0u8; 20]);
    push_bytes_if(&mut out, "authchal", authchal, &[0u8; 12]);
    push_bytes_if(&mut out, "pubkey", pubkey, &[0u8; 32]);
    push_bytes_if(&mut out, "body", body, &[]);
    Some(sd(Protocol::Fc00, out, Vec::new()))
}
