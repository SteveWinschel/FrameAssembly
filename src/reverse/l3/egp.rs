//! Exterior Gateway Protocol (EGP) (`egp`) reverse decompiler.
//!
//! Standard: RFC 888 / RFC 904 (IANA 8).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `egp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_egp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 10 {
        return None;
    }
    let version = *payload.first()?;
    let mtype = *payload.get(1)?;
    let code = *payload.get(2)?;
    let status = *payload.get(3)?;
    let wire_csum = c_be_u16(payload, 4)?;
    let asnum = c_be_u16(payload, 6)?;
    let seqnum = c_be_u16(payload, 8)?;
    let mut tmp = payload.to_vec();
    tmp[4] = 0;
    tmp[5] = 0;
    let calc_csum = crate::builders::carriers::internet_checksum(&tmp);
    let egpdata = payload.get(10..).unwrap_or(&[]);
    let mut tokens = String::from("egp");
    push_if(&mut tokens, "version", version, 2);
    push_if(&mut tokens, "mtype", mtype, 5);
    push_if(&mut tokens, "code", code, 0);
    push_if(&mut tokens, "status", status, 0);
    if wire_csum != calc_csum && wire_csum != 0 {
        push_if(&mut tokens, "checksum", wire_csum, 0);
    }
    push_if(&mut tokens, "asnum", asnum, 65001);
    push_if(&mut tokens, "seqnum", seqnum, 1);
    push_bytes_if(&mut tokens, "egpdata", egpdata, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Egp,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
