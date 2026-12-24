//! Gateway-to-Gateway Protocol (`ggp`) reverse decompiler.
//!
//! Standard: RFC 823 (IANA 3).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `ggp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ggp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let mtype = *payload.first()?;
    let code = *payload.get(1)?;
    let updateseq = c_be_u16(payload, 2)?;
    let ggpdata = payload.get(4..).unwrap_or(&[]);
    let mut tokens = String::from("ggp");
    push_if(&mut tokens, "mtype", mtype, 8);
    push_if(&mut tokens, "code", code, 0);
    push_if(&mut tokens, "updateseq", updateseq, 0);
    push_bytes_if(&mut tokens, "ggpdata", ggpdata, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Ggp,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
