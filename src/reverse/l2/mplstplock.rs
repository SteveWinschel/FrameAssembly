//! MPLS-TP Lock Instruct (RFC 6435 LI) (`mplstplock`) reverse decompiler.
//!
//! Standard: RFC 6435 (GAL Label 13 + G-ACh 0x0026).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `mplstplock` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mplstplock(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::mplstplock::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Mplstplock,
            String::from("mplstplock"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload.len() < 12 || payload.get(..8)? != [0x00, 0x00, 0xD1, 0x01, 0x10, 0x00, 0x00, 0x26] {
        return None;
    }
    let residual = if payload.len() > def.len() {
        payload.get(def.len()..).unwrap_or(&[]).to_vec()
    } else {
        let tail = payload.get(12..).unwrap_or(&[]);
        if tail.iter().all(|&b| b == 0) {
            Vec::new()
        } else {
            tail.to_vec()
        }
    };
    let mut tokens = String::from("mplstplock");
    push_if(&mut tokens, "ver", *payload.get(8)? >> 4, 1);
    push_if(&mut tokens, "reserved", *payload.get(9)?, 0);
    push_if(&mut tokens, "refreshtimer", c_be_u16(payload, 10)?, 0);
    Some(sd(Protocol::Mplstplock, tokens, residual))
}
