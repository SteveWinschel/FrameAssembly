//! IEEE 802.2 SNAP Frame (RFC 1042) (`snap`) reverse decompiler.
//!
//! Standard: IEEE 802.2 SNAP / RFC 1042 (DSAP/SSAP=0xAA, Ctrl=0x03).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `snap` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_snap(payload: &[u8]) -> Option<ProtocolDissection> {
    if super::ddp::dissect_ddp(payload).is_some()
        || super::edp::dissect_edp(payload).is_some()
        || super::fdp::dissect_fdp(payload).is_some()
        || super::sonmp::dissect_sonmp(payload).is_some()
    {
        return None;
    }
    let def = crate::builders::l2::snap::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Snap,
            String::from("snap"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload.len() < 8
        || payload.get(..3)? != [0xAA, 0xAA, 0x03]
        || payload.get(3..6)? == [0x00, 0x00, 0x0C]
    {
        return None;
    }
    let oui = payload.get(3..6)?;
    let pid = c_be_u16(payload, 6)?;
    let snapdata = payload.get(8..)?;
    let mut tokens = String::from("snap");
    push_bytes_if(&mut tokens, "oui", oui, &[0x00, 0x00, 0x00]);
    push_if(&mut tokens, "pid", pid, 0x0800);
    if snapdata != &def[8..28] && snapdata != &def[8..] {
        push_bytes_if(&mut tokens, "snapdata", snapdata, &def[8..28]);
    }
    Some(sd(Protocol::Snap, tokens, Vec::new()))
}
