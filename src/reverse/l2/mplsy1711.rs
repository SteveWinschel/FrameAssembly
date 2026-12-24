//! MPLS ITU-T Y.1711 OAM (`mplsy1711`) reverse decompiler.
//!
//! Standard: ITU-T Y.1711 (MPLS OAM Alert Label 14, 44-byte payload).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `mplsy1711` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mplsy1711(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::mplsy1711::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Mplsy1711,
            String::from("mplsy1711"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload.len() < 20
        || payload.get(..4)? != [0x00, 0x00, 0xE1, 0x01]
        || payload.get(18..20)? != [0xFF, 0xFF]
    {
        return None;
    }
    let residual = if payload.len() > def.len() {
        payload.get(def.len()..).unwrap_or(&[]).to_vec()
    } else {
        let tail = payload.get(20..).unwrap_or(&[]);
        if tail.iter().all(|&b| b == 0) {
            Vec::new()
        } else {
            tail.to_vec()
        }
    };
    let mut tokens = String::from("mplsy1711");
    push_if(&mut tokens, "func", *payload.get(4)?, 1);
    push_if(&mut tokens, "ttsitype", *payload.get(5)?, 0);
    push_if(&mut tokens, "defect", c_be_u16(payload, 6)?, 0);
    Some(sd(Protocol::Mplsy1711, tokens, residual))
}
