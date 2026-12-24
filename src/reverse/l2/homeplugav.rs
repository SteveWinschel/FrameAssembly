//! HomePlug AV / IEEE 1901 Powerline MME (`homeplugav`) reverse decompiler.
//!
//! Standard: HomePlug AV 1.1 / IEEE 1901-2010.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_le_u16, push_bytes_if};
use crate::reverse::{push_hex, push_if};
use alloc::string::String;

/// Attempts to dissect a `homeplugav` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_homeplugav(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 9 {
        return None;
    }
    let mmv = *payload.first()?;
    let mmtype = c_le_u16(payload, 1)?;
    let b3 = *payload.get(3)?;
    let b4 = *payload.get(4)?;
    let fmi = u16::from_le_bytes([b3, b4]);
    let oui = payload.get(5..8)?;
    let devcap = *payload.get(8)?;
    let mut tokens = String::from("homeplugav");
    push_if(&mut tokens, "mmv", mmv, 1);
    push_hex(&mut tokens, "mmtype", u64::from(mmtype), 0xA000, 4);
    push_hex(&mut tokens, "fmi", u64::from(fmi), 0, 4);
    push_bytes_if(&mut tokens, "oui", oui, &[0x00, 0xB0, 0x52]);
    push_if(&mut tokens, "devcap", devcap, 0);
    let consumed = 46usize.min(payload.len());
    Some(ProtocolDissection {
        protocol: Protocol::Homeplugav,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
