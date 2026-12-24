//! HP Encapsulated Remote Mirroring (`hperm`) reverse decompiler.
//!
//! Standard: HP ProCurve/Aruba Encapsulated Remote Mirroring (UDP 7932).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::push_bytes_if;

/// Attempts to dissect an `hperm` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hperm(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::hperm::DEFAULT_BODY;
    if payload.len() < 26 || payload.get(..12) != def.get(..12) {
        return None;
    }
    let inner = payload.get(12..).unwrap_or(&[]);
    let mut tokens = String::from("hperm");
    push_bytes_if(&mut tokens, "innerbytes", inner, &def[12..]);
    Some(ProtocolDissection {
        protocol: Protocol::Hperm,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
