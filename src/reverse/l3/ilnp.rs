//! Identifier-Locator Network Protocol (IPv6 Nonce) (`ilnp`) reverse decompiler.
//!
//! Standard: RFC 6744 (IPv6 Destination Options Nonce type 0x8B).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::push_bytes_if;

/// Attempts to dissect an `ilnp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ilnp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 || payload.get(2).copied() != Some(0x8B) {
        return None;
    }
    let nonce = payload.get(4..8)?;
    let mut tokens = String::from("ilnp");
    push_bytes_if(&mut tokens, "nonce", nonce, &[0x11, 0x22, 0x33, 0x44]);
    Some(ProtocolDissection {
        protocol: Protocol::Ilnp,
        tokens,
        residual_payload: payload.get(8..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
