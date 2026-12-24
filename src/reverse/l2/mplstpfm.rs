//! MPLS-TP Fault Management (RFC 6427 FM) (`mplstpfm`) reverse decompiler.
//!
//! Standard: RFC 6427 (GAL Label 13 + G-ACh 0x0058).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `mplstpfm` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mplstpfm(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::mplstpfm::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Mplstpfm,
            String::from("mplstpfm"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload.len() < 12 || payload.get(..8)? != [0x00, 0x00, 0xD1, 0x01, 0x10, 0x00, 0x00, 0x58] {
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
    let mut tokens = String::from("mplstpfm");
    push_if(&mut tokens, "ver", *payload.get(8)? >> 4, 1);
    push_if(&mut tokens, "msgtype", *payload.get(9)?, 1);
    push_if(&mut tokens, "fmflags", *payload.get(10)?, 0);
    push_if(&mut tokens, "refreshtimer", *payload.get(11)?, 0);
    Some(sd(Protocol::Mplstpfm, tokens, residual))
}
