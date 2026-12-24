//! Host Monitoring Protocol (HMP) (`hmp`) reverse decompiler.
//!
//! Standard: RFC 869 (IANA 20).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `hmp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hmp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let mtype = *payload.first()?;
    let version = *payload.get(1)?;
    let seqnum = c_be_u16(payload, 2)?;
    let hmpdata = payload.get(4..).unwrap_or(&[]);
    let mut tokens = String::from("hmp");
    push_if(&mut tokens, "mtype", mtype, 1);
    push_if(&mut tokens, "version", version, 0);
    push_if(&mut tokens, "seqnum", seqnum, 0);
    push_bytes_if(&mut tokens, "hmpdata", hmpdata, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Hmp,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
